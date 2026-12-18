"""Restore the original, hash-checked M3 relationship file without overwriting edits."""
import gzip
import hashlib
import json
from pathlib import Path
from tempfile import NamedTemporaryFile

root=Path(__file__).resolve().parent
manifest=json.loads((root/'outputs/kb_rebuild/current/clean_build.json').read_bytes())
dest=root/'M3_elements/link.tsv'
expected=manifest['inputs']['M3_elements/link.tsv']
def check(p):
    with p.open('rb') as f:
        if hashlib.file_digest(f,'sha256').hexdigest()!=expected:
            raise SystemExit('Hash mismatch. Keep any local edits separately and verify link.tsv.gz against the release.')
if dest.exists():
    check(dest)
else:
    tmp=None
    try:
        with gzip.open(dest.with_suffix('.tsv.gz'),'rb') as src, NamedTemporaryFile(dir=dest.parent,delete=False) as f:
            tmp=Path(f.name)
            while chunk:=src.read(1024*1024):
                f.write(chunk)
        check(tmp)
        if dest.exists():raise SystemExit('Another process created link.tsv. Run this command again.')
        tmp.replace(dest)
    finally:
        if tmp:tmp.unlink(missing_ok=True)
print('Verified M3_elements/link.tsv',expected)
