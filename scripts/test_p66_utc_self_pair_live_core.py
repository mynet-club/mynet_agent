#!/usr/bin/env python3
"""Isolated GUI self-pair bridge against the real UTC Core mTLS admin port."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import traceback

ROOT = Path(__file__).resolve().parents[1]
GUI = ROOT.parent / "mynet_gui"
API = ROOT.parent / "mynet_api"
UTC = ROOT.parent / "mynet_utc"
sys.path.insert(0, str(UTC / "tests"))
import test_multi_control_edge_rendezvous as e2e  # noqa: E402


def snapshot(repo: Path) -> dict:
    def out(*args: str) -> str:
        return subprocess.check_output(["git", *args], cwd=repo, text=True).strip()
    names = (out("diff", "HEAD", "--name-only") + "\n" + out("ls-files", "--others", "--exclude-standard")).splitlines()
    return {"repo": str(repo), "head": out("rev-parse", "HEAD"), "status": out("status", "--short"),
            "diff_stat": out("diff", "HEAD", "--stat"),
            "worktree_sha256": {name: hashlib.sha256((repo / name).read_bytes()).hexdigest()
                                for name in names if name and (repo / name).is_file()}}


def main() -> int:
    evidence = Path(tempfile.mkdtemp(prefix="p66self-core."))
    evidence.chmod(0o700)
    home, temp_root = evidence / "home", evidence / "tmp"
    home.mkdir(mode=0o700)
    temp_root.mkdir(mode=0o700)
    log_path = evidence / "self-pair-live-core.log"
    repos = [ROOT, GUI, API, UTC]
    before = [snapshot(repo) for repo in repos]
    (evidence / "inputs.json").write_text(json.dumps(before, indent=2) + "\n")
    ports: list[int] = []
    real_free_port = e2e.free_port
    real_run = e2e.run
    real_launch = e2e.launch
    real_harness_start = e2e.Harness.start
    real_write_private = e2e.write_private
    real_mkdtemp = tempfile.mkdtemp
    run_root: Path | None = None
    started_processes: list[subprocess.Popen] = []
    go_process: subprocess.Popen | None = None
    go_log_handle = None
    go_admin_port = 0
    managed = None
    if not __debug__:
        raise RuntimeError("Python assertions required")
    if "--managed" in sys.argv:
        from p66_managed import ManagedPair
        managed = ManagedPair(evidence, ports)
    result = 1
    started = time.time()

    def capture_port() -> int:
        value = real_free_port()
        ports.append(value)
        return value

    def capture_temp(*args, **kwargs):
        nonlocal run_root
        path = Path(real_mkdtemp(*args, **kwargs))
        if path.name.startswith("utc-multi-ctrl-"):
            run_root = path
        return str(path)

    def capture_launch(stack, command, logpath, extra_env=None):
        if managed:
            if logpath.exists():
                raise FileExistsError(logpath)
            managed.record("launch", command=list(map(str, command)), cwd=os.getcwd(), log=logpath.name)
            # Store only runtime text logs, never PKI or the SQLite database.
            log = stack.enter_context((evidence / logpath.name).open("xb"))
            process = subprocess.Popen(command, stdout=log, stderr=log, env={
                **os.environ, "MN_UTC_CORE_AUTH_POOL_WORKER":"0", **(extra_env or {})})
            os.symlink(log.name, logpath)
            def stop():
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=8)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
            stack.callback(stop)
        else:
            process = real_launch(stack, command, logpath, extra_env)
        started_processes.append(process)
        return process

    def capture_harness_start(harness, *args, **kwargs):
        process = real_harness_start(harness, *args, **kwargs)
        started_processes.append(process)
        return process

    def write_admin_allow_with_accel(path, data):
        if Path(path).name == "admin.allow" and "inventory:write" in data and "accel:write" not in data:
            data = data.rstrip() + "\nspiffe://mynet/utc/tenant/1/control, accel:write, utc, 1\n"
        return real_write_private(path, data)

    def start_go_test(root: Path):
        nonlocal go_process, go_log_handle, go_admin_port
        if go_process is not None:
            return
        if len(ports) < 6:
            raise RuntimeError("Core, admin, control and relay ports not captured before test launch")
        go_admin_port = ports[1]
        openssl = os.environ.get("OPENSSL", "openssl")
        e2e.make_leaf(root, openssl, "p66-b")
        e2e.make_leaf(root, openssl, "p66-c")
        ext = evidence / "admin-client.ext"
        ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                       "extendedKeyUsage=clientAuth\nsubjectAltName=URI:spiffe://mynet/utc/tenant/1/control\n")
        cert, key, csr = root / "p66-admin-client.pem", root / "p66-admin-client.key", root / "p66-admin-client.csr"
        (evidence / "admin-key-location.txt").write_text(str(key) + "\n")
        subprocess.run([openssl, "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-keyout", str(key), "-out", str(csr), "-subj", "/CN=p66-isolated-admin"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=20)
        subprocess.run([openssl, "x509", "-req", "-in", str(csr), "-CA", str(root / "trusted.pem"),
                        "-CAkey", str(root / "trusted.key"), "-CAcreateserial", "-out", str(cert),
                        "-days", "1", "-extfile", str(ext)], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=20)
        key.chmod(0o600)
        env = os.environ.copy()
        runtime_prefix = root / "runtime-prefix"
        runtime_bin = runtime_prefix / "bin"
        runtime_bin.mkdir(parents=True, mode=0o700)
        shutil.copy2(UTC / "bin/macos/utcd", runtime_bin / "utcd")
        (runtime_bin / "utcd").chmod(0o700)
        env.update(MYNET_P66_API=str(API), MYNET_P66_GUI=str(GUI), MYNET_P66_UTC=str(UTC),
                   MYNET_PREFIX=str(runtime_prefix),
                   MYNET_UTCD_CHECK_BINARY=str(UTC / "bin/macos/utcd"),
                   MYNET_P66_CORE_ADMIN_ADDR=f"tls://127.0.0.1:{go_admin_port}",
                   MYNET_P66_CORE_ADMIN_CA=str(root / "trusted.pem"),
                   MYNET_P66_CORE_ADMIN_CERT=str(cert), MYNET_P66_CORE_ADMIN_KEY=str(key),
                   MYNET_P66_CORE_SPKI_3764021915150631=e2e.spki(openssl, root, "p66-b"),
                   MYNET_P66_CORE_SPKI_3764021915150632=e2e.spki(openssl, root, "p66-c"),
                   HOME=str(home), TMPDIR=str(temp_root))
        command = ["go", "test", "-count=1", "-timeout=220s", "-v", "-run",
                   "^TestP66GUIAxiosPairsThroughSingleLaravelProcess$", "./cmd/mynetd"]
        if managed:
            managed.configure(root, env)
            binary = evidence / "p66.test"
            build = ["go", "test", "-c", "-o", str(binary), "./cmd/mynetd"]
            env["GOCACHE"] = subprocess.check_output(["go", "env", "GOCACHE"], text=True,
                env={**env, "HOME": previous_home or str(home)}).strip()
            with (evidence / "build.log").open("x") as log:
                t0 = time.time()
                rc = subprocess.run(build, cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT, timeout=200).returncode
                arch = subprocess.check_output(["file", str(binary)], text=True).strip() if not rc else ""
                managed.record("build", command=build, cwd=str(ROOT), started=t0, code=rc, arch=arch)
                if not rc and os.uname().machine not in arch:
                    raise RuntimeError("unexpected host architecture")
                if rc or not binary.is_file():
                    raise RuntimeError("Go build")
            managed.utcd = env["MYNET_UTCD_CHECK_BINARY"]
            command = [str(binary), "-test.v", "-test.timeout=180s", "-test.run", command[-2]]
        go_log_handle = (evidence / "go-self-pair.log").open("x", encoding="utf-8")
        go_log_handle.write("cwd=" + str(ROOT) + "\ncommand=" + json.dumps(command) + "\n")
        go_log_handle.write(f"target=127.0.0.1:{go_admin_port} auth=temporary-mTLS tenant=1\n")
        go_log_handle.write("start_utc=" + time.strftime("%FT%TZ", time.gmtime()) + "\n")
        go_log_handle.flush()
        go_process = subprocess.Popen(command, cwd=ROOT, env=env, stdout=go_log_handle,
                                      stderr=subprocess.STDOUT, start_new_session=True)

    def run_with_real_core_probe(root, args, stack):
        def live_core_self_pair(_root, _stack, *_payload_args):
            if not managed:
                start_go_test(root)
            try:
                code = go_process.wait(timeout=240)
            except subprocess.TimeoutExpired:
                os.killpg(go_process.pid, 15)
                try: go_process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(go_process.pid, 9)
                    go_process.wait()
                code = 124
            go_log_handle.write("end_utc=" + time.strftime("%FT%TZ", time.gmtime()) + f"\nexit_code={code}\n")
            go_log_handle.close()
            admin_port = go_admin_port
            output = (evidence / "go-self-pair.log").read_text(errors="replace")
            required = ["--- PASS: TestP66GUIAxiosPairsThroughSingleLaravelProcess",
                        "nested PHPUnit command=phpunit --filter test_agent_pair_jsonl_bridge_keeps_one_database_and_session",
                        "nested Laravel PHPUnit summary: OK (1 test,",
                        "pairs A-B idempotently, syncs, adds A-C, then revokes both peers in order",
                        "P66_LIVE_CORE_PAIR_RESPONSE_COUNT 2",
                        "P66_LIVE_CORE_DESIRED A=outbox B=HubAdminTransport.deliver C=HubAdminTransport.deliver scope=utc",
                        "P66_DB_SUMMARY ensure_calls=0 policy_count=2"]
            if managed:
                pair = next(iter(managed.active))
                expected = required[:3] + ["holds a self-service pair for managed Relay traffic before revoke",
                                           f"P66_DYNAMIC_REVOKED {pair} projection checked and manager stopped"]
                if code or not all(key in output for key in expected) or "--- SKIP:" in output or "--- FAIL:" in output:
                    raise RuntimeError("incomplete dynamic assertions")
                if not re.search(r"Tests\s+1 passed \| 1 skipped \(2\)", output):
                    raise RuntimeError("unexpected Vitest selection")
                managed.record("suite", go_pass=1, gui_pass=1, php_pass=1, failed=0,
                               gui_skipped=1, excluded="legacy pair-chain", pair=pair)
                managed.complete = True
                return
            misses = [marker for marker in required if marker not in output]
            if code != 0 or misses:
                raise RuntimeError(f"live Core GUI pair bridge exit={code}; missing markers={misses}")
            summary = next((line[line.index("P66_DB_SUMMARY "):] for line in output.splitlines()
                            if "P66_DB_SUMMARY " in line), "")
            routes_match = re.search(r"pair_routes=(\[.*\])$", summary)
            if not routes_match:
                raise RuntimeError("live pair bridge omitted its route result summary")
            routes = json.loads(routes_match.group(1))
            pair_ids = sorted({int(row["pair_id"]) for row in routes if int(row.get("pair_id", 0)) > 0})
            state_path = root / "core-state" / "inventory.state"
            if not state_path.is_file() or len(pair_ids) != 2:
                raise RuntimeError("real Core inventory or two unique live pair IDs missing")
            inventory_lines = [line for line in state_path.read_text(errors="replace").splitlines()
                               if line.startswith("apr ") and any(
                                   re.search(rf"\b{pair_id}\b", line) for pair_id in pair_ids)]
            (evidence / "core-live-pair-inventory-lines.txt").write_text("\n".join(inventory_lines) + "\n")
            approvals = []
            for line in state_path.read_text(errors="replace").splitlines():
                fields = line.split()
                if len(fields) == 8 and fields[0] == "apr" and int(fields[2]) in pair_ids:
                    approvals.append({"transport_id": int(fields[1]), "pair_id": int(fields[2]),
                                      "revision": int(fields[3]), "side": int(fields[5]),
                                      "modes": int(fields[6]), "state": int(fields[7])})
            revoked = {pair_id: [row for row in approvals if row["pair_id"] == pair_id]
                       for pair_id in pair_ids}
            if any(len(rows) != 2 or {row["state"] for row in rows} != {0} or
                   {row["revision"] for row in rows} != {2} for rows in revoked.values()):
                raise RuntimeError("Core inventory rows after GUI revoke are " + json.dumps(approvals))
            (evidence / "core-live-pair-state.json").write_text(json.dumps(
                {"pair_ids": pair_ids, "approvals": approvals, "revoked": True}, indent=2) + "\n")
            print("PASS GUI pair/revoke actions used same SQLite Sanctum session and live Core mTLS ENSURE/REVOKE")
            (evidence / "self-pair-result.json").write_text(json.dumps({
                "admin_port": admin_port, "process_exit": code,
                "required_markers": required, "missing_markers": misses,
                "pair_ids": pair_ids, "core_revoked_sides": len(approvals),
                "raw_log": str(evidence / "go-self-pair.log"),
                "limitations": ["data-plane payload for dynamically allocated Core pair is not asserted"]}, indent=2) + "\n")

        if managed:
            managed.start, managed.process, managed.finish = start_go_test, lambda: go_process, live_core_self_pair
            args.laravel_source, args.managed_probe = managed.source, managed.probe
        else:
            args.gnb_probe = live_core_self_pair
        return real_run(root, args, stack)

    try:
        previous_home, previous_tmpdir = os.environ.get("HOME"), os.environ.get("TMPDIR")
        os.environ["HOME"], os.environ["TMPDIR"] = str(home), str(temp_root)
        e2e.free_port = capture_port
        e2e.launch = capture_launch
        e2e.Harness.start = capture_harness_start
        e2e.write_private = write_admin_allow_with_accel
        e2e.run = run_with_real_core_probe
        tempfile.mkdtemp = capture_temp
        sys.argv = [str(UTC / "tests/test_multi_control_edge_rendezvous.py"),
                    "--core-runner", str(UTC / "bin/macos/utc-core"),
                    "--edge-runner", str(UTC / "bin/macos/utc-edge"),
                    "--grant-runner", str(UTC / "bin/macos/utc"),
                    "--utcd", str(UTC / "bin/macos/utcd"), "--utc", str(UTC / "bin/macos/utc")]
        if managed:
            sys.argv += ["--laravel-rates", str(API)]
            managed.record("entry", command=[sys.executable,"-B",str(Path(__file__).resolve()),"--managed"],
                           embedded=sys.argv, cwd=os.getcwd())
        with log_path.open("x", encoding="utf-8") as log:
            original_out, original_err = sys.stdout, sys.stderr
            sys.stdout = sys.stderr = log
            try:
                e2e.main()
                result = 0
            except BaseException:
                traceback.print_exc(file=log)
                result = 1
            finally:
                sys.stdout, sys.stderr = original_out, original_err
    finally:
        e2e.free_port, e2e.run, e2e.launch = real_free_port, real_run, real_launch
        tempfile.mkdtemp = real_mkdtemp
        e2e.Harness.start = real_harness_start
        e2e.write_private = real_write_private
        if previous_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = previous_home
        if previous_tmpdir is None:
            os.environ.pop("TMPDIR", None)
        else:
            os.environ["TMPDIR"] = previous_tmpdir

    if managed:
        if not getattr(managed, "complete", False) or any(p.poll()!=0 for p in started_processes):
            result = 1
        managed.record("waited", exits=[[p.pid,p.poll()] for p in started_processes])
        managed.events.close()
    all_stopped = all(process.poll() is not None for process in started_processes)
    if run_root is not None and run_root.exists() and all_stopped:
        for name in ("core.log", "api-http.log", "peer.log", "data1.log", "data2.log"):
            if (run_root / name).is_file() and not (evidence / name).exists():
                (evidence / name).write_text((run_root / name).read_text(errors="replace"))
        shutil.rmtree(run_root)
    cleaned = run_root is None or not run_root.exists()

    after = [snapshot(repo) for repo in repos]
    (evidence / "after.json").write_text(json.dumps(after, indent=2) + "\n")
    restored = before == after
    artifact_files = [Path(__file__), ROOT / "cmd/mynetd/p66_utc_action_through_localapi_test.go",
                      API / "app/Modules/Utc/tests/Feature/P66PairActionBridgeTest.php",
                      UTC / "tests/test_multi_control_edge_rendezvous.py",
                      UTC / "bin/macos/utc-core", UTC / "bin/macos/utc-edge", UTC / "bin/macos/utcd"]
    if managed:
        artifact_files.extend([evidence / "p66.test", ROOT / "scripts/p66_managed.py",
            GUI / "src/services/local/__tests__/p66UtcPairChain.integration.test.ts",
            UTC / "tests/managed_rate_fixture.py", API / "tests/fixtures/utc-core-sync.php"])
    artifacts = {str(path): hashlib.sha256(path.read_bytes()).hexdigest()
                 for path in artifact_files if path.is_file()}
    (evidence / "artifact-sha256.json").write_text(json.dumps(artifacts, indent=2) + "\n")
    lines = ["# P66 GUI self-pair live Core evidence", "",
             ("- Dynamic suite: Go 1 PASS, PHPUnit 1 PASS, Vitest 1 PASS / 1 SKIP (legacy excluded), 0 FAIL."
              if managed and result == 0 else "- See raw logs for individual assertions."),
             f"- {'PASS' if result == 0 and restored and all_stopped and cleaned else 'FAIL'} real Core admin mTLS GUI pair/revoke; exit={result}; worktree_restored={restored}",
             f"- raw UTC/Go logs={log_path}, {evidence / 'go-self-pair.log'}",
             f"- temporary admin key path={ (evidence / 'admin-key-location.txt').read_text().strip() if (evidence / 'admin-key-location.txt').is_file() else 'not-created' }; removed with run_root={cleaned}",
             f"- run_root cleaned={cleaned}; all tracked Core/edge/client processes exited={all_stopped}",
             f"- started={time.strftime('%FT%TZ', time.gmtime(started))} ended={time.strftime('%FT%TZ', time.gmtime())}",
             "- pair IDs are returned by real Core ENSURE_AD_PAIR and inserted into the same Laravel SQLite database.",
             ("- Managed dynamic assertions in chain.jsonl. Only a complete suite is accepted." if managed else
              "- data-plane payload for the dynamically allocated Core pair remains outside this fixture.")]
    (evidence / "INDEX.md").write_text("\n".join(lines) + "\n")
    print(evidence / "INDEX.md")
    return 0 if result == 0 and restored and all_stopped and cleaned else 1


if __name__ == "__main__":
    raise SystemExit(main())
