import concurrent.futures
import hashlib
import ipaddress
import json
import logging
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

import requests
import yaml
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

LINKS_FILE = Path('../links.txt')
OUTPUT_DIR = Path('./')
# version 2: sing-box 1.10+ | version 3: 1.11+ | version 4: 1.13+
RULE_SET_VERSION = 3
# 是否在输出目录保留中间 .json 源文件（False 则仅输出 .srs）
KEEP_JSON = False
MAX_WORKERS = 5

MAP_DICT = {
    'DOMAIN': 'domain',
    'HOST': 'domain',
    'DOMAIN-SUFFIX': 'domain_suffix',
    'HOST-SUFFIX': 'domain_suffix',
    'DOMAIN-KEYWORD': 'domain_keyword',
    'HOST-KEYWORD': 'domain_keyword',
    'DOMAIN-REGEX': 'domain_regex',
    'DOMAIN-WILDCARD': 'domain_wildcard',
    'IP-CIDR': 'ip_cidr',
    'IP-CIDR6': 'ip_cidr',
    'IP6-CIDR': 'ip_cidr',
    'SRC-IP-CIDR': 'source_ip_cidr',
    'DST-PORT': 'port',
    'DEST-PORT': 'port',
    'SRC-PORT': 'source_port',
    'PROCESS-NAME': 'process_name',
    'PROCESS-PATH': 'process_path',
}

# 这 5 个字段在同一个 sing-box Headless Rule 对象内天然是 OR 关系，合并可共享 Trie
OR_MERGED_FIELDS = ('domain', 'domain_suffix', 'domain_keyword', 'domain_regex', 'ip_cidr')

LABEL_RE = re.compile(r'^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?$')
PCRE_UNSUPPORTED_RE = re.compile(r'\(\?[=!<]|\\[1-9]')


def create_session() -> requests.Session:
    session = requests.Session()
    session.headers.update({'User-Agent': 'Mozilla/5.0'})
    retry = Retry(
        total=3,
        backoff_factor=2,
        status_forcelist=(429, 500, 502, 503, 504),
        allowed_methods=('GET',),
    )
    adapter = HTTPAdapter(max_retries=retry, pool_connections=MAX_WORKERS, pool_maxsize=MAX_WORKERS)
    session.mount('http://', adapter)
    session.mount('https://', adapter)
    return session


def normalize_ip_cidr(val: str) -> Optional[str]:
    try:
        return str(ipaddress.ip_network(val.strip(), strict=False))
    except ValueError:
        return None


def normalize_domain(val: str, allow_single: bool = False) -> Optional[str]:
    d = val.strip().lower().lstrip('+.')
    if not d or len(d) > 253 or d.endswith('.') or '..' in d:
        return None
    parts = d.split('.')
    if not allow_single and len(parts) < 2:
        return None
    if any(not p or len(p) > 63 or not LABEL_RE.match(p) for p in parts):
        return None
    if parts[-1].isdigit():
        return None
    return d


def wildcard_to_regex(val: str) -> Optional[str]:
    w = val.strip().lower()
    if not w or not re.match(r'^[a-z0-9._*?-]+$', w):
        return None
    escaped = re.escape(w).replace(r'\*', '.*').replace(r'\?', '.')
    return f'^{escaped}$'


def is_valid_re2_regex(pattern: str) -> bool:
    if not pattern or PCRE_UNSUPPORTED_RE.search(pattern):
        return False
    try:
        re.compile(pattern)
        return True
    except re.error:
        return False


def parse_port_value(val: str, base_key: str) -> Optional[tuple[str, Any]]:
    v = val.strip().replace('-', ':')
    if v.isdigit():
        port = int(v)
        return (base_key, port) if 1 <= port <= 65535 else None
    if ':' in v:
        parts = v.split(':')
        if len(parts) == 2 and all(p.isdigit() for p in parts):
            start, end = int(parts[0]), int(parts[1])
            if 1 <= start <= end <= 65535:
                return (f'{base_key}_range', f'{start}:{end}')
    return None


def clean_line(raw: str) -> str:
    line = raw.strip()
    if not line or line.startswith(('#', '//', ';')):
        return ''
    line = re.split(r'\s+(?:#|//)', line, maxsplit=1)[0].strip()
    if line.startswith(('- ', '* ')):
        line = line[2:].strip()
    if len(line) >= 2 and line[0] == line[-1] and line[0] in ("'", '"'):
        line = line[1:-1].strip()
    return '' if not line or line.startswith(('#', '//', ';')) else line


# ==========================================
# AST 逻辑规则解析器
# ==========================================
def extract_balanced_parens(s: str) -> Optional[str]:
    """提取最外层配对括号表达式，并自动忽略括号后附带的 ',策略名'"""
    s = s.strip()
    if not s.startswith('('):
        return None
    depth = 0
    end_idx = -1
    for i, ch in enumerate(s):
        if ch == '(':
            depth += 1
        elif ch == ')':
            depth -= 1
            if depth < 0:
                return None
            if depth == 0:
                end_idx = i
                break
    if end_idx == -1 or depth != 0:
        return None
    tail = s[end_idx + 1:].strip()
    if tail and (not tail.startswith(',') or '(' in tail or ')' in tail):
        return None
    return s[1:end_idx].strip()


def split_args_by_comma(s: str) -> list[str]:
    args: list[str] = []
    depth = 0
    buf: list[str] = []
    for ch in s:
        if ch == '(':
            depth += 1
        elif ch == ')':
            depth -= 1
        if ch == ',' and depth == 0:
            item = ''.join(buf).strip()
            if item:
                args.append(item)
            buf = []
        else:
            buf.append(ch)
    last = ''.join(buf).strip()
    if last:
        args.append(last)
    return args


def build_standard_rule(item: str) -> Optional[tuple[str, Any]]:
    if ',' in item:
        rtype_raw, rest = (p.strip() for p in item.split(',', 1))
        mapped = MAP_DICT.get(rtype_raw.upper())
        if not mapped:
            return None
        # DOMAIN-REGEX 内部可能含 {1,3} 逗号，不做二次按逗号切分
        val = rest if mapped == 'domain_regex' else rest.split(',', 1)[0].strip()
    else:
        if item.startswith(('+.', '.')):
            mapped, val = 'domain_suffix', item
        elif normalize_ip_cidr(item):
            mapped, val = 'ip_cidr', item
        elif '*' in item or '?' in item:
            mapped, val = 'domain_wildcard', item
        else:
            mapped, val = 'domain', item

    if not val:
        return None

    if mapped == 'domain':
        d = normalize_domain(val, allow_single=False)
        return ('domain', d) if d else None

    if mapped == 'domain_suffix':
        d = normalize_domain(val, allow_single=True)
        return ('domain_suffix', d) if d else None

    if mapped == 'domain_keyword':
        kw = val.lower()
        return ('domain_keyword', kw) if re.match(r'^[a-z0-9._-]+$', kw) else None

    if mapped == 'domain_wildcard':
        rx = wildcard_to_regex(val)
        return ('domain_regex', rx) if rx else None

    if mapped == 'domain_regex':
        return ('domain_regex', val) if is_valid_re2_regex(val) else None

    if mapped in ('ip_cidr', 'source_ip_cidr'):
        cidr = normalize_ip_cidr(val)
        return (mapped, cidr) if cidr else None

    if mapped in ('port', 'source_port'):
        return parse_port_value(val, mapped)

    if mapped in ('process_name', 'process_path'):
        return (mapped, val)

    return None


def parse_logic_rule_ast(s: str) -> Optional[dict[str, Any]]:
    s = s.strip()
    while s.startswith('(') and s.endswith(')'):
        inner = extract_balanced_parens(s)
        if inner is None:
            break
        s = inner

    match = re.match(r'^(AND|OR|NOT)\s*,(.*)$', s, re.IGNORECASE)
    if not match:
        std = build_standard_rule(s)
        return {std[0]: [std[1]]} if std else None

    mode = match.group(1).lower()
    inner_body = extract_balanced_parens(match.group(2))
    if not inner_body:
        return None

    raw_args = split_args_by_comma(inner_body)
    if not raw_args:
        return None

    parsed_rules: list[dict[str, Any]] = []
    for arg in raw_args:
        parsed = parse_logic_rule_ast(arg)
        # 严格传播：任一子条件无法识别，整条逻辑规则直接丢弃，避免放宽匹配范围
        if parsed is None:
            return None
        parsed_rules.append(parsed)

    if mode == 'not':
        if len(parsed_rules) == 1:
            parsed_rules[0]['invert'] = True
            return parsed_rules[0]
        return {'type': 'logical', 'mode': 'and', 'rules': parsed_rules, 'invert': True}

    if len(parsed_rules) == 1:
        return parsed_rules[0]
    return {'type': 'logical', 'mode': mode, 'rules': parsed_rules}


def fetch_and_parse_rules(session: requests.Session, url: str) -> tuple[dict[str, set[Any]], list[dict[str, Any]]]:
    resp = session.get(url, timeout=30)
    resp.raise_for_status()
    raw_text = resp.text
    if not raw_text.strip():
        raise ValueError('上游返回空内容')

    if url.endswith(('.yaml', '.yml')) or re.search(r'^payload\s*:', raw_text, re.MULTILINE):
        try:
            data = yaml.safe_load(raw_text)
            items = data.get('payload', data) if isinstance(data, dict) else data
            if not isinstance(items, list):
                items = raw_text.splitlines()
        except yaml.YAMLError:
            items = raw_text.splitlines()
    else:
        items = raw_text.splitlines()

    categorized: dict[str, set[Any]] = {}
    logical_seen: set[str] = set()
    logical_rules: list[dict[str, Any]] = []

    for raw in items:
        if not isinstance(raw, str):
            continue
        item = clean_line(raw)
        if not item:
            continue

        if re.match(r'^(AND|OR|NOT)\s*,', item, re.IGNORECASE):
            parsed = parse_logic_rule_ast(item)
            if parsed:
                key = json.dumps(parsed, sort_keys=True, ensure_ascii=False)
                if key not in logical_seen:
                    logical_seen.add(key)
                    logical_rules.append(parsed)
            continue

        std = build_standard_rule(item)
        if std:
            categorized.setdefault(std[0], set()).add(std[1])

    return categorized, logical_rules


def assemble_ruleset(categorized: dict[str, set[Any]], logical_rules: list[dict[str, Any]]) -> dict[str, Any]:
    rules: list[dict[str, Any]] = []

    # 1. 目标域名/IP 字段合并到同一对象，保持 OR 语义并共享 Succinct Trie
    primary = {k: sorted(categorized[k]) for k in OR_MERGED_FIELDS if categorized.get(k)}
    if primary:
        rules.append(primary)

    # 2. 端口组（port 与 port_range 同对象内为 OR；独立于域名/IP 避免变成 AND）
    for base in ('port', 'source_port'):
        group: dict[str, Any] = {}
        if categorized.get(base):
            group[base] = sorted(categorized[base])
        if categorized.get(f'{base}_range'):
            group[f'{base}_range'] = sorted(categorized[f'{base}_range'])
        if group:
            rules.append(group)

    # 3. 其他独立匹配项，各自单列以保持 OR 关系
    for key in ('source_ip_cidr', 'process_name', 'process_path'):
        if categorized.get(key):
            rules.append({key: sorted(categorized[key])})

    # 4. 追加逻辑规则
    rules.extend(logical_rules)
    return {'version': RULE_SET_VERSION, 'rules': rules}


def derive_base_name(link: str) -> str:
    stem = Path(urlparse(link).path).stem
    if stem and re.match(r'^[\w.-]+$', stem):
        return stem
    digest = hashlib.sha256(link.encode('utf-8')).hexdigest()[:10]
    return f'ruleset_{digest}'


def process_single_link(session: requests.Session, link: str, base_name: str, output_dir: Path) -> Path:
    categorized, logical_rules = fetch_and_parse_rules(session, link)
    ruleset = assemble_ruleset(categorized, logical_rules)
    if not ruleset['rules']:
        raise ValueError('未解析出任何有效规则')

    output_dir.mkdir(parents=True, exist_ok=True)
    srs_path = output_dir / f'{base_name}.srs'
    json_payload = json.dumps(ruleset, ensure_ascii=False, indent=2)

    if KEEP_JSON:
        json_path = output_dir / f'{base_name}.json'
        json_path.write_text(json_payload, encoding='utf-8')
        compile_src = json_path
        res = subprocess.run(
            ['sing-box', 'rule-set', 'compile', '--output', str(srs_path), str(compile_src)],
            capture_output=True,
            text=True,
        )
    else:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_json = Path(tmp) / f'{base_name}.json'
            tmp_json.write_text(json_payload, encoding='utf-8')
            res = subprocess.run(
                ['sing-box', 'rule-set', 'compile', '--output', str(srs_path), str(tmp_json)],
                capture_output=True,
                text=True,
            )

    if res.returncode != 0:
        raise RuntimeError(f"sing-box 编译失败: {res.stderr.strip()}")

    logging.info(f"✅ 编译成功: {srs_path.name} (规则对象 {len(ruleset['rules'])} 组)")
    return srs_path


def main() -> None:
    if not LINKS_FILE.exists():
        logging.error(f"找不到文件: {LINKS_FILE}")
        sys.exit(1)

    links = [
        line.strip()
        for line in LINKS_FILE.read_text(encoding='utf-8').splitlines()
        if line.strip() and not line.strip().startswith('#')
    ]
    if not links:
        logging.error(f"{LINKS_FILE} 中没有有效链接")
        sys.exit(1)

    # 提前检查是否存在同名输出冲突
    tasks: list[tuple[str, str]] = []
    seen_names: dict[str, str] = {}
    for link in links:
        name = derive_base_name(link)
        if name in seen_names:
            logging.error(f"输出文件名冲突 '{name}':\n  1) {seen_names[name]}\n  2) {link}")
            sys.exit(1)
        seen_names[name] = link
        tasks.append((link, name))

    session = create_session()
    failed: list[str] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        future_map = {
            executor.submit(process_single_link, session, link, name, OUTPUT_DIR): (link, name)
            for link, name in tasks
        }
        for future in concurrent.futures.as_completed(future_map):
            link, name = future_map[future]
            try:
                future.result()
            except Exception as e:
                logging.error(f"❌ [{name}] 处理失败 ({link}): {e}")
                failed.append(name)

    if failed:
        logging.error(f"共 {len(failed)} 个规则集构建失败，中断流程: {', '.join(failed)}")
        sys.exit(1)


if __name__ == '__main__':
    main()
