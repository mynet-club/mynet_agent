"""Run a frozen Go test binary from its package directory, preserving raw evidence."""

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import tempfile


def check(log, expected, code):
    runs = Counter(re.findall(r"^=== RUN +([^\s]+)", log, re.M))
    states = {
        state: Counter(re.findall(r"^\s*--- " + state + r": (\S+)", log, re.M))
        for state in ("PASS", "FAIL", "SKIP")
    }
    missing = sorted(set(expected) - set(states["PASS"]))
    ok = (code == 0 and bool(expected) and not missing and runs == states["PASS"]
          and not states["FAIL"] and not states["SKIP"]
          and "WARNING: DATA RACE" not in log and log.rstrip().endswith("\nPASS"))
    return dict(accepted=ok, runs=runs, missing=missing, states=states)


def now():
    return datetime.now(timezone.utc).isoformat()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("binary", type=Path)
    p.add_argument("cases", nargs="+", help="Required top-level test names or subtests")
    p.add_argument("--manifest", type=Path, required=True, help="Frozen source manifest")
    p.add_argument("--sha256", required=True, help="Expected test binary SHA256")
    args = p.parse_args()
    if not all(re.fullmatch(r"Test\w+(/[\w.-]+)*", case) for case in args.cases):
        p.error("expected literal test names")
    binary = args.binary.resolve(strict=True)
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    if digest != args.sha256:
        p.error("test binary digest mismatch")
    os.umask(0o077)
    root = Path(tempfile.mkdtemp(prefix="p64-proof-"))
    print(root, flush=True)
    manifest = args.manifest.read_bytes()
    (root / "inputs").write_bytes(manifest)
    names = sorted({case.split("/")[0] for case in args.cases})
    cmd = [str(binary), "-test.v", "-test.timeout=90s", "-test.run=^(" + "|".join(names) + ")$"]
    record = dict(cwd=os.getcwd(), command=cmd, sha256=digest, os=platform.platform(),
                  artifact=subprocess.check_output(["file", str(binary)], text=True).strip(),
                  source_manifest=hashlib.sha256(manifest).hexdigest(), expected=args.cases,
                  start=now(), log=str(root / "raw.log"))
    with (root / "raw.log").open("xb") as out:
        proc = subprocess.Popen(cmd, stdout=out, stderr=subprocess.STDOUT)
        record.update(pid=proc.pid, exit=proc.wait(), end=now())
    report = check((root / "raw.log").read_text(errors="replace"), args.cases, record["exit"])
    (root / "result.json").write_text(json.dumps({**record, **report}, indent=2))
    return 0 if report["accepted"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
