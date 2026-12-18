"""Verify stored files and original payloads against the offline source manifest."""
import gzip, hashlib, json, sys, zipfile, pathlib

IN = pathlib.Path(__file__).resolve().parent.parent / "M0_inputs"

def main():
    m = json.loads((IN / "manifest.json").read_text(encoding="utf-8"))
    bad = []
    for f in m["files"]:
        p = IN / f["stored_as"]
        if not p.exists():
            bad.append((f["id"], "Missing file")); continue
        raw = p.read_bytes()
        if hashlib.sha256(raw).hexdigest() != f["stored_sha256"]:
            bad.append((f["id"], "Stored file hash mismatch")); continue
        if f.get("packed") == "zip":
            with zipfile.ZipFile(p) as z:
                raw = z.read(z.namelist()[0])
        elif f.get("packed") == "gz":
            raw = gzip.decompress(raw)
        if hashlib.sha256(raw).hexdigest() != f["sha256"]:
            bad.append((f["id"], "Original payload hash mismatch"))
    n = len(m["files"])
    for i, why in bad: print("FAIL", i, why)
    print(f"OK {n - len(bad)}/{n}")
    return 1 if bad else 0

if __name__ == "__main__":
    sys.exit(main())
