# evidence/tools/extract_log_excerpt.py
# 사용: python extract_log_excerpt.py SRC.jsonl --lines 239,240,2430-2490 [--grep run_llm_sqli_agent] --out OUT.jsonl
import argparse, hashlib, json, re, sys

SECRET_PATTERNS = [
    (re.compile(r'sk-ant-[A-Za-z0-9_\-]{10,}'), '[REDACTED_KEY]'),
    (re.compile(r'sk-[A-Za-z0-9_\-]{16,}'), '[REDACTED_KEY]'),
    (re.compile(r'github_pat_[A-Za-z0-9_]{20,}'), '[REDACTED_TOKEN]'),
    (re.compile(r'gh[pousr]_[A-Za-z0-9]{20,}'), '[REDACTED_TOKEN]'),
    (re.compile(r'hf_[A-Za-z0-9]{20,}'), '[REDACTED_TOKEN]'),
    (re.compile(r'AKIA[0-9A-Z]{16}'), '[REDACTED_KEY]'),
    (re.compile(r'(?i)bearer\s+[A-Za-z0-9._\-]{16,}'), 'Bearer [REDACTED]'),
    (re.compile(r'[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}'), '[REDACTED_EMAIL]'),
    (re.compile(r'(?i)C:\\Users\\[^\\/"\s]+'), '%USERPROFILE%'),
    (re.compile(r'/(?:home|Users)/(?!lab\b)[^/\s"]+'), '/home/[USER]'),
]
# 기록의 메타데이터 중 내용과 무관하고 개인 정보가 될 수 있는 키
DROP_KEYS = {'cwd', 'sessionId', 'userId', 'gitBranch', 'version', 'requestId', 'uuid',
             'parentUuid', 'signature', 'thinking', 'encrypted_content', 'usage', 'userType',
             'isSidechain', 'leafUuid'}
REVIEW = re.compile(r'(?i)password|passwd|secret|token|api[_-]?key|private')

def redact(s):
    for pat, rep in SECRET_PATTERNS:
        s = pat.sub(rep, s)
    return s

def clean(x):
    if isinstance(x, dict):
        return {k: clean(v) for k, v in x.items() if k not in DROP_KEYS and not (k == 'type' and v == 'thinking')}
    if isinstance(x, list):
        return [clean(v) for v in x if not (isinstance(v, dict) and v.get('type') == 'thinking')]
    if isinstance(x, str):
        return redact(x)
    return x

def parse_lines(spec):
    out = set()
    for part in spec.split(','):
        a, _, b = part.partition('-')
        out.update(range(int(a), int(b or a) + 1))
    return out

ap = argparse.ArgumentParser()
ap.add_argument('src'); ap.add_argument('--lines', required=True)
ap.add_argument('--grep', default=None, help='범위 안에서 이 문자열이 든 줄만')
ap.add_argument('--out', required=True)
a = ap.parse_args()
want = parse_lines(a.lines)
h = hashlib.sha256()
rows, flagged = [], []
with open(a.src, 'rb') as f:
    for n, raw in enumerate(f, 1):
        h.update(raw)
        if n not in want:
            continue
        text = raw.decode('utf-8')
        if a.grep and a.grep not in text:
            continue
        cleaned = clean(json.loads(text))
        rows.append(dict(line=n, line_sha256=hashlib.sha256(raw.rstrip(b'\r\n')).hexdigest(), excerpt=cleaned))
        if REVIEW.search(json.dumps(cleaned, ensure_ascii=False)):
            flagged.append(n)
src_name = redact(a.src.replace('/', '\\').split('\\')[-1])
with open(a.out, 'w', encoding='utf-8', newline='\n') as o:
    o.write(json.dumps(dict(source_file=src_name, source_sha256=h.hexdigest(),
                            note='Excerpt of selected lines; metadata dropped; secrets, emails and user paths redacted'),
                       ensure_ascii=False) + '\n')
    for r in rows:
        o.write(json.dumps(r, ensure_ascii=False) + '\n')
print(f'{len(rows)} lines written to {a.out}; source sha256 {h.hexdigest()}')
if flagged:
    print('사람이 직접 확인할 줄(비밀번호·토큰 같은 단어 포함):', flagged)
