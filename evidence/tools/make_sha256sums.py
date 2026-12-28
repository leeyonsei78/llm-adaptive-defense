"""Write or verify evidence/SHA256SUMS in `sha256sum` format (relative paths, sorted, LF).

Usage:
    python make_sha256sums.py          # (re)write SHA256SUMS for every file under evidence/ except SHA256SUMS
    python make_sha256sums.py --check  # verify like `sha256sum -c SHA256SUMS` (also reports unlisted files)
Standard library only. Paths are relative to the evidence/ directory, with forward slashes.
"""
import hashlib
import sys
from pathlib import Path

EV = Path(__file__).resolve().parents[1]
SUMS = EV / 'SHA256SUMS'


def files():
    return sorted(p.relative_to(EV).as_posix() for p in EV.rglob('*')
                  if p.is_file() and p != SUMS and '__pycache__' not in p.parts)


def digest(rel):
    return hashlib.sha256((EV / rel).read_bytes()).hexdigest()


if '--check' in sys.argv:
    listed = {}
    for line in SUMS.read_text(encoding='utf-8').splitlines():
        h, rel = line.split('  ', 1)
        listed[rel] = h
    bad = 0
    for rel, h in listed.items():
        ok = (EV / rel).is_file() and digest(rel) == h
        bad += not ok
        print(f'{rel}: {"OK" if ok else "FAILED"}')
    extra = sorted(set(files()) - set(listed))
    for rel in extra:
        print(f'{rel}: NOT LISTED')
    print(f'{len(listed) - bad}/{len(listed)} OK, {len(extra)} unlisted')
    sys.exit(1 if bad or extra else 0)

lines = [f'{digest(rel)}  {rel}' for rel in files()]
SUMS.write_text('\n'.join(lines) + '\n', encoding='utf-8', newline='\n')
print(f'wrote {len(lines)} entries to {SUMS}')
