#!/usr/bin/env python3
"""Isolated real-Core pair lease, budget, metering and revocation evidence.

Reuses mynet_utc's real Core + Laravel SQLite + Relay + dual-client test and
captures only sanitized pair generation, directional usage, and process exit
facts before that test removes its private temporary tree.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import traceback


ROOT = Path(__file__).resolve().parents[1]
UTC = Path(os.environ.get("MYNET_P66_UTC", str(ROOT.parent / "mynet_utc"))).resolve()
API = Path(os.environ.get("MYNET_P66_API", str(ROOT.parent / "mynet_api"))).resolve()
GUI = Path(os.environ.get("MYNET_P66_GUI", str(ROOT.parent / "mynet_gui"))).resolve()
UTC_TESTS = UTC / "tests"
sys.path.insert(0, str(UTC_TESTS))
import test_multi_control_edge_rendezvous as e2e  # noqa: E402
import managed_rate_fixture as rate_fixture  # noqa: E402


def git_snapshot(repo: Path) -> dict:
    def out(args: list[str]) -> str:
        return subprocess.check_output(args, cwd=repo, text=True, stderr=subprocess.DEVNULL).strip()

    paths = (out(["git", "diff", "HEAD", "--name-only"]) + "\n" +
             out(["git", "ls-files", "--others", "--exclude-standard"])).splitlines()
    hashes = {}
    for name in paths:
        path = repo / name
        if name and path.is_file():
            hashes[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    return {"repo": str(repo), "head": out(["git", "rev-parse", "HEAD"]),
            "status": out(["git", "status", "--short"]),
            "diff_stat": out(["git", "diff", "HEAD", "--stat"]),
            "worktree_sha256": hashes}


def safe_runtime_facts(run_root: Path, tracked: list[subprocess.Popen]) -> dict:
    facts: dict = {"run_root": str(run_root), "pairs": [], "endpoint_lease_install_lines": [],
                   "usage_rows": [], "usage_summaries": [], "approvals": [],
                   "processes": [], "sanitized_diagnostics": {}}
    issuance = run_root / "core-state" / "pair-issuance"
    for pair_id in (1001, 1002):
        current = issuance / f"p{pair_id}" / "current"
        fields = {}
        if current.is_file():
            for line in current.read_text(errors="replace").splitlines():
                key, sep, value = line.partition("=")
                if sep and key in {"pair_id", "pair_gen"}:
                    fields[key] = int(value)
            fields.setdefault("pair_id", pair_id)
        facts["pairs"].append({"path": str(current), **fields})

    pattern = re.compile(r"material bundle installed pair=(\d+) gen=(\d+) side=(\d+) window=(\d+)")
    for node in ("n178", "n182", "mac"):
        path = run_root / f"{node}.log"
        if path.is_file():
            for match in pattern.finditer(path.read_text(errors="replace")):
                pair, gen, side, window = map(int, match.groups())
                if pair in (1001, 1002):
                    facts["endpoint_lease_install_lines"].append(
                        {"endpoint": node, "pair_id": pair, "pair_gen": gen,
                         "side": side, "window": window})

    database = run_root / "api.sqlite"
    if database.is_file():
        with sqlite3.connect(database) as db:
            facts["usage_rows"] = [list(row) for row in db.execute(
                "SELECT tenant_id,budget_id,period_id,pair_id,pair_gen,edge_id,ab_bytes,ba_bytes,"
                "uncertain_bytes,final FROM utc_budget_usage ORDER BY period_id,pair_id,edge_id")]
            facts["usage_summaries"] = [list(row) for row in db.execute(
                "SELECT tenant_id,pair_id,pair_gen,direction,anchor,billable,budget_id,period_id,"
                "gifted_bytes,overage_bytes,state FROM utc_usage_summaries "
                "ORDER BY period_id,pair_id,direction")]
            facts["approvals"] = [list(row) for row in db.execute(
                "SELECT tenant_id,transport_id,pair_id,side,state,revision "
                "FROM utc_relay_pair_approvals ORDER BY pair_id,side")]
            facts["pair_policies"] = [list(row) for row in db.execute(
                "SELECT tenant_id,pair_id,budget_id,max_mbps,byte_limit,revision "
                "FROM utc_pair_policies ORDER BY pair_id")]
            facts["shared_budgets"] = [list(row) for row in db.execute(
                "SELECT tenant_id,budget_id,period_id,budget_mbps,budget_bytes,revision,revoked "
                "FROM utc_shared_budgets ORDER BY period_id")]
            facts["api_edges"] = [list(row) for row in db.execute(
                "SELECT edge_id,tenant_id,endpoint,spki_sha256_current,declared_state,approval_state "
                "FROM utc_relay_inventory ORDER BY edge_id")]

    facts["relay_status"] = {}
    for relay in ("data1", "data2"):
        path = run_root / f"{relay}-state" / "status"
        if path.is_file():
            body = json.loads(path.read_text())
            data = body.get("data", {})
            facts["relay_status"][relay] = {
                key: data[key] for key in ("pair_rate_limited", "revoked", "active_pairs")
                if key in data
            }

    sensitive_assignment = re.compile(
        r"(?i)\b(token|secret|password|private[_-]?key|credential|bearer|signature|pem)\s*[:=]\s*\S+")
    relevant_line = re.compile(r"(?i)(error|failed|denied|reject|managed_sync|snapshot|pair|lease|budget|http)")
    for name in ("core.log", "api-http.log", "api.log", "ctrl1.log", "ctrl2.log",
                 "data1.log", "data2.log", "n178.log", "n182.log", "mac.log"):
        path = run_root / name
        if path.is_file():
            lines = []
            for line in path.read_text(errors="replace").splitlines():
                if relevant_line.search(line):
                    clean = sensitive_assignment.sub(r"\1=<redacted>", line)
                    lines.append(clean[:1000])
            facts["sanitized_diagnostics"][name] = lines[-80:]

    for proc in tracked:
        facts["processes"].append({"pid": proc.pid,
                                   "executable": Path(proc.args[0]).name if isinstance(proc.args, list) else "unknown",
                                   "waited_exit_code": proc.poll()})
    return facts


def main() -> int:
    evidence = Path(tempfile.mkdtemp(prefix="p66pair-runtime.",
                                     dir=os.environ.get("TMPDIR", "/tmp")))
    evidence.chmod(0o700)
    variant = os.environ.get("MYNET_P66_PAIR_VARIANT", "budget")
    if variant not in {"budget", "rate", "gui", "takeover"}:
        raise ValueError("MYNET_P66_PAIR_VARIANT must be budget, rate, gui or takeover")
    home, temp_root = evidence / "home", evidence / "tmp"
    home.mkdir(mode=0o700)
    temp_root.mkdir(mode=0o700)
    log_path = evidence / f"real-pair-{variant}.log"
    repos = [ROOT, GUI, API, UTC]
    before = [git_snapshot(repo) for repo in repos]
    (evidence / "inputs.json").write_text(json.dumps(before, indent=2) + "\n")
    original_stdout, original_stderr = sys.stdout, sys.stderr
    run_root: Path | None = None
    generated_ports: list[int] = []
    tracked: list[subprocess.Popen] = []
    harness_children: list[subprocess.Popen] = []
    gui_helpers: list[dict] = []
    gui_session: dict = {}
    gui_harness = None
    gui_mac_process: subprocess.Popen | None = None
    facts: dict = {}
    gui_facts: dict = {}
    originals = {}
    api_sources: list = []
    exit_code = 125
    start = time.time()

    required = [UTC / "bin/macos/utc-core", UTC / "bin/macos/utc-edge",
                UTC / "bin/macos/utc", UTC / "bin/macos/utcd",
                UTC_TESTS / "test_multi_control_edge_rendezvous.py",
                UTC_TESTS / "managed_rate_fixture.py",
                API / "tests/fixtures/utc-core-sync.php",
                API / "vendor/autoload.php"]
    if variant in {"gui", "takeover"}:
        required.extend([GUI / "node_modules/.bin/vitest",
                         GUI / "src/services/local/__tests__/p66GuiManagerRuntime.integration.test.ts",
                         ROOT / "cmd/mynetd/p66_gui_utc_manager_helper_test.go"])
    missing = [str(path) for path in required if not path.is_file()]
    real_mkdtemp = tempfile.mkdtemp
    real_rmtree = shutil.rmtree
    real_launch = e2e.launch
    real_harness_start = e2e.Harness.start
    real_verify_bidir_udp = e2e.verify_bidir_udp
    real_free_port = e2e.free_port
    real_rate_source = rate_fixture.LaravelRateSource
    real_e2e_run = e2e.run

    def capture_root_create(*args, **kwargs):
        nonlocal run_root
        path = Path(real_mkdtemp(*args, **kwargs))
        if path.name.startswith("utc-multi-ctrl-"):
            run_root = path
        return str(path)

    def capture_process_launch(stack, command, logpath, extra_env=None):
        process = real_launch(stack, command, logpath, extra_env)
        tracked.append(process)
        return process

    def capture_client_start(harness, *args, **kwargs):
        nonlocal gui_harness, gui_mac_process
        if variant == "gui" and args and args[0] in {"n178", "n182"}:
            process = launch_gui_helper(harness.root, args[0], kwargs["config"])
            harness.processes.append(process)
            tracked.append(process)
            harness_children.append(process)
            return process
        process = real_harness_start(harness, *args, **kwargs)
        if variant == "takeover" and args and args[0] in {"n178", "n182"}:
            originals[args[0]] = (harness, process, Path(kwargs["config"]))
        tracked.append(process)
        harness_children.append(process)
        if variant == "gui" and args and args[0] == "mac":
            gui_harness, gui_mac_process = harness, process
        return process

    def capture_verify_bidir_udp(*args, **kwargs):
        if variant == "gui" and not gui_session:
            start_gui_test()
        return real_verify_bidir_udp(*args, **kwargs)

    def takeover_probe(root, _stack, send_a, port_a, receive_b, port_b, _data1):
        # The harness has already verified both directions with the old clients.
        core_log = root / "core.log"
        previous = core_log.read_text()
        old_matches = set(re.findall(r"global rendezvous START pair=1001 gen=1 match=(\d+)", previous))
        if not old_matches or set(originals) != {"n178", "n182"}:
            raise AssertionError("missing active original pair")
        retired = {}
        for node, (harness, child, _) in originals.items():
            harness.stop(child)
            retired[node] = {"pid": child.pid, "exit": child.wait(timeout=10)}
            if child.returncode != 0:
                raise AssertionError(f"{node} did not exit cleanly")
        gui_facts.update(retired=retired, previous_matches=sorted(old_matches))
        for node in ("n178", "n182"):
            harness, _, config = originals[node]
            replacement = launch_gui_helper(root, node, config)
            harness.processes.append(replacement)
            tracked.append(replacement)
            harness_children.append(replacement)
        start_gui_test()
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            common = set(re.findall(r"global rendezvous START pair=1001 gen=1 match=(\d+)",
                                    core_log.read_text()[len(previous):])) - old_matches
            for side, helper in enumerate(gui_helpers):
                log = helper["log"].read_text(errors="replace")
                if f"material bundle installed pair=1001 gen=1 side={side} window=1 " not in log:
                    common.clear()
                common.intersection_update(re.findall(
                    r"state=START request=\d+ pair=1001 gen=1 match=(\d+)", log))
            if common:
                gui_facts.update(replacement_matches=sorted(common))
                break
            time.sleep(0.05)
        else:
            raise TimeoutError("no fresh shared Core START with both material sides")
        finish_gui_probe(send_a, port_a, receive_b, port_b)
        print("PASS runtime manager takeover restored bidirectional payloads after old process exit")

    def capture_port():
        port = real_free_port()
        generated_ports.append(port)
        return port

    class InventoryLaravelRateSource(real_rate_source):
        def __init__(self, root, stack, api_checkout, pairs, **kwargs):
            super().__init__(root, stack, api_checkout, pairs, **kwargs)
            ports = generated_ports[2:6]
            if len(ports) != 4:
                raise RuntimeError("expected Core test to allocate Core/admin/Ctrl/Ctrl/Relay/Relay ports")
            openssl = os.environ.get("OPENSSL", "openssl")
            relay_edges = []
            for edge_id, node, region, port, epoch in zip(
                    (10, 11, 1, 2), ("ctrl1", "ctrl2", "data1", "data2"),
                    ("r0", "r3", "r1", "r2"), ports, (40, 43, 41, 42)):
                relay_edges.append(dict(
                    edge_id=edge_id, tenant_id=1, owner_type="official", pool_id=region,
                    region=region, visibility="public", address="127.0.0.1", port=port,
                    endpoint=f"127.0.0.1:{port}", family=1, modes_mask=16, shard_count=8,
                    reactor_count=1, max_streams=64, max_pairs=64, max_mbps=100,
                    sort_order=edge_id, trust_tier="standard", cost_tier=0,
                    valid_from="2020-01-01 00:00:00", valid_until="2099-01-01 00:00:00",
                    descriptor_digest=e2e.DIGEST_HEX,
                    spki_sha256_current=e2e.spki(openssl, root, node), cert_epoch=epoch,
                    inventory_revision=1, dedicated=0, declared_state="active",
                    approval_state="approved", approved_at="2020-01-01 00:00:00",
                    approved_by="p66-isolated-test", audit_ref="p66-isolated-test",
                    created_by="p66-isolated-test", updated_by="p66-isolated-test",
                    created_at="2020-01-01 00:00:00", updated_at="2020-01-01 00:00:00"))

            with sqlite3.connect(root / "api.sqlite") as db:
                columns = list(relay_edges[0])
                for edge in relay_edges:
                    db.execute("INSERT INTO utc_relay_inventory (scope," +
                               ",".join(columns) + ") VALUES (" +
                               ",".join("?" for _ in range(len(columns) + 1)) + ")",
                               ("utc", *(edge[name] for name in columns)))
                db.commit()
            api_sources.append(self)


    def capture_before_remove(path, *args, **kwargs):
        nonlocal facts
        candidate = Path(path)
        if run_root is not None and candidate == run_root:
            facts = safe_runtime_facts(run_root, tracked)
            if gui_facts:
                facts["gui_runtime"] = gui_facts
                lease_pattern = re.compile(
                    r"material bundle installed pair=(\d+) gen=(\d+) side=(\d+) window=(\d+)")
                for helper in gui_facts.get("helpers", []):
                    for match in lease_pattern.finditer(Path(helper["log"]).read_text(errors="replace")):
                        pair, generation, side, window = map(int, match.groups())
                        facts["endpoint_lease_install_lines"].append({
                            "endpoint": helper["node"], "pair_id": pair, "pair_gen": generation,
                            "side": side, "window": window})
        return real_rmtree(path, *args, **kwargs)

    helper_binary = evidence / "mynetd.test"
    helper_build_command = ["go", "test", "-c", "-o", str(helper_binary), "."]

    def launch_gui_helper(root: Path, node: str, source_path: Path) -> subprocess.Popen:
        if not helper_binary.exists():
            build = subprocess.run(helper_build_command, cwd=ROOT / "cmd/mynetd", env=os.environ.copy(),
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=300)
            if build.returncode != 0:
                raise RuntimeError("isolated Go manager helper compile failed: " + build.stdout[-3000:])
        helper_home = root / f"agent-{node}"
        conf_dir, prefix_bin = helper_home / "conf" / "utc", helper_home / "prefix" / "bin"
        conf_dir.mkdir(parents=True, mode=0o700)
        prefix_bin.mkdir(parents=True, mode=0o700)
        config_text = Path(source_path).read_text()
        state_match = re.search(r"(?m)^state_dir=(.+)$", config_text)
        if not state_match:
            raise RuntimeError(f"generated {node} config lacks state_dir")
        config_path = conf_dir / "utcd.conf"
        config_path.write_text(config_text)
        config_path.chmod(0o600)
        references = {}
        for key in ("identity_ref", "trust_ref", "material_ref"):
            match = re.search(rf"(?m)^{key}=(.+)$", config_text)
            if not match:
                raise RuntimeError(f"generated {node} config lacks {key}")
            references[key] = match.group(1)
        refs_path = conf_dir / "utcd.refs"
        refs_path.write_text("".join(f"{key}={value}\n" for key, value in (
            ("identity_ref", references["identity_ref"]), ("trust_ref", references["trust_ref"]),
            ("material_ref", references["material_ref"]), ("state_dir", state_match.group(1)))))
        refs_path.chmod(0o600)
        binary = prefix_bin / "utcd"
        shutil.copyfile(UTC / "bin/macos/utcd", binary)
        binary.chmod(0o700)
        ready_path, status_path = helper_home / "ready.json", helper_home / "status.json"
        child_log_path = evidence / f"go-helper-{node}.log"
        child_log = child_log_path.open("x", encoding="utf-8")
        child_env = {key: os.environ[key] for key in ("PATH",) if key in os.environ}
        child_env.update(HOME=str(helper_home), MYNET_HOME=str(helper_home),
                         MYNET_PREFIX=str(helper_home / "prefix"), MYNET_UTC_CONFIG=str(config_path),
                         MYNET_UTC_REFS=str(refs_path), MYNET_P66_NODE="700" if node == "n178" else "701",
                         MYNET_P66_HELPER_READY=str(ready_path), MYNET_P66_HELPER_STATUS=str(status_path))
        command = [str(helper_binary), "-test.run", "^TestP66GUIUTCManagerHelper$", "-test.timeout=115s"]
        process = subprocess.Popen(command, cwd=ROOT, env=child_env, stdout=child_log, stderr=subprocess.STDOUT)
        record = {"node": node, "ready": ready_path, "status": status_path,
                  "log": child_log_path, "process": process, "command": command}
        gui_helpers.append(record)
        deadline = time.monotonic() + 20
        while not ready_path.is_file():
            if process.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError(f"Go helper {node} did not publish localapi listener")
            time.sleep(0.05)
        return process

    def start_gui_test():
        if gui_session:
            return
        gui_command = [str(GUI / "node_modules/.bin/vitest"), "run",
                       "src/services/local/__tests__/p66GuiManagerRuntime.integration.test.ts",
                       "--environment", "node", "--reporter=verbose"]
        payload_gate, payload_release = evidence / "both-managers-enabled", evidence / "payload-checked"
        gui_env = {key: os.environ[key] for key in ("PATH",) if key in os.environ}
        gui_env.update(HOME=str(home), NODE_ENV="test",
                       MYNET_P66_HELPER_A=str(gui_helpers[0]["ready"]),
                       MYNET_P66_HELPER_B=str(gui_helpers[1]["ready"]),
                       MYNET_P66_PAYLOAD_GATE=str(payload_gate),
                       MYNET_P66_PAYLOAD_RELEASE=str(payload_release))
        process = subprocess.Popen(gui_command, cwd=GUI, env=gui_env, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, text=True)
        tracked.append(process)
        gui_started = time.monotonic()
        gui_session.update(command=gui_command, process=process, gate=payload_gate,
                           release=payload_release, started=gui_started)
        deadline = time.monotonic() + 25
        while not payload_gate.is_file():
            if process.poll() is not None or time.monotonic() >= deadline:
                raise TimeoutError("GUI did not enable both Agent managers")
            time.sleep(0.05)

    def finish_gui_probe(send_a, port_a, receive_b, port_b):
        real_verify_bidir_udp(send_a, port_a, receive_b, port_b, "GUI manager pair", timeout=6)

        if len(api_sources) != 1:
            raise AssertionError(f"expected one isolated Laravel source, got {len(api_sources)}")
        live_before = [json.loads(row["status"].read_text()) for row in gui_helpers]
        pids_before = [row.get("pid", 0) for row in live_before]
        if len(pids_before) != 2 or any(pid <= 0 for pid in pids_before) or any(
                row["process"].poll() is not None for row in gui_helpers):
            raise AssertionError("both manager-owned utcd PIDs must be alive before policy revoke")
        relay_paths = [run_root / f"{name}-state" / "status" for name in ("data1", "data2")]
        relay_before = [int(json.loads(path.read_text()).get("data", {}).get("revoked", 0))
                        for path in relay_paths]
        # The fixture's empty publish calls its real Laravel withdraw action.
        api_sources[0].publish(13, [])
        deadline = time.monotonic() + 12
        relay_after = relay_before
        while time.monotonic() < deadline:
            relay_after = [int(json.loads(path.read_text()).get("data", {}).get("revoked", 0))
                           for path in relay_paths]
            if all(after > before for before, after in zip(relay_before, relay_after)):
                break
            time.sleep(0.05)
        if not all(after > before for before, after in zip(relay_before, relay_after)):
            raise TimeoutError("Laravel withdraw did not increment both Relay revoke counters")

        denied_ab = {b"P66_DENY_AB_" + os.urandom(16) for _ in range(8)}
        denied_ba = {b"P66_DENY_BA_" + os.urandom(16) for _ in range(8)}
        for payload in denied_ab:
            send_a.sendto(payload, ("127.0.0.1", port_a))
        for payload in denied_ba:
            receive_b.sendto(payload, ("127.0.0.1", port_b))
        deadline = time.monotonic() + 1.0
        leaked_ab, leaked_ba = set(), set()
        while time.monotonic() < deadline:
            try:
                packet = receive_b.recv(2048)
                if packet in denied_ab:
                    leaked_ab.add(packet)
            except TimeoutError:
                pass
            try:
                packet = send_a.recv(2048)
                if packet in denied_ba:
                    leaked_ba.add(packet)
            except TimeoutError:
                pass
        live_after = [json.loads(row["status"].read_text()) for row in gui_helpers]
        pids_after = [row.get("pid", 0) for row in live_after]
        if pids_after != pids_before or any(row["process"].poll() is not None for row in gui_helpers):
            raise AssertionError("manager PID changed or exited before GUI disable")
        if leaked_ab or leaked_ba:
            raise AssertionError("distinct payload crossed a Relay after Laravel withdraw")
        gui_facts.update(policy_snapshot_revoked=True, relay_revoked_before=relay_before,
                         relay_revoked_after=relay_after, manager_pids_before=pids_before,
                         manager_pids_after=pids_after, denied_ab_sent=len(denied_ab),
                         denied_ba_sent=len(denied_ba), denied_ab_delivered=len(leaked_ab),
                         denied_ba_delivered=len(leaked_ba))
        print("PASS Laravel empty snapshot revoked both live Relay lanes while original manager PIDs remained active")
        print("PASS distinct post-revoke probes delivered zero packets in either direction")
        gui_session["release"].write_text("checked")
        process = gui_session["process"]
        try:
            gui_output, _ = process.communicate(timeout=30)
        except subprocess.TimeoutExpired:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
            raise TimeoutError("GUI Vitest did not finish both manager stops")
        filtered_vitest = [line.strip() for line in gui_output.splitlines()
                           if "✓ src/services/local/__tests__/p66GuiManagerRuntime.integration.test.ts" in line
                           or line.strip().startswith(("Test Files", "Tests ", "Duration"))]
        gui_facts.update(vitest_command=gui_session["command"],
                         vitest_elapsed_seconds=round(time.monotonic() - gui_session["started"], 3),
                         vitest_exit=process.returncode, vitest_summary=filtered_vitest)
        if process.returncode != 0:
            raise RuntimeError(f"GUI manager chain or bidirectional payload assertion failed exit={process.returncode}")
        rows = []
        for row in gui_helpers:
            child = row["process"]
            child_exit = child.wait(timeout=20)
            status = json.loads(row["status"].read_text()) if row["status"].is_file() else {}
            if child_exit != 0 or status.get("enabled") is not False or status.get("running") is not False:
                raise AssertionError(f"helper {row['node']} final manager state is not stopped")
            for pid in status.get("observed_pids", []):
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    pass
                else:
                    raise AssertionError(f"manager-owned utcd PID {pid} survived disable")
            rows.append({"node": row["node"], "helper_pid": child.pid, "helper_exit": child_exit,
                         "status": status, "command": row["command"], "log": str(row["log"])})
        gui_facts.update(helpers=rows, gui_command=gui_session["command"], gui_exit=process.returncode,
                         unique_payload_ab=True, unique_payload_ba=True,
                         manager_children_stopped=True)
        if gui_harness is not None and gui_mac_process is not None and gui_mac_process.poll() is None:
            gui_harness.stop(gui_mac_process)
            gui_facts["mac_helper_exit"] = gui_mac_process.returncode
        print("PASS GUI localApi enabled two real Agent managers and stopped both processes")
        print("PASS same pair forwarded distinct payloads in both directions while managers ran")

    def gui_probe(_root, _stack, send_a, port_a, receive_b, port_b, _data1):
        finish_gui_probe(send_a, port_a, receive_b, port_b)

    try:
        original_home, original_tmpdir = os.environ.get("HOME"), os.environ.get("TMPDIR")
        os.environ["HOME"], os.environ["TMPDIR"] = str(home), str(temp_root)
        with log_path.open("x", encoding="utf-8") as log:
            sys.stdout = sys.stderr = log
            helper_command = [sys.executable, str(UTC_TESTS / "test_multi_control_edge_rendezvous.py"),
                              "--core-runner", str(UTC / "bin/macos/utc-core"),
                              "--edge-runner", str(UTC / "bin/macos/utc-edge"),
                              "--grant-runner", str(UTC / "bin/macos/utc"),
                              "--utcd", str(UTC / "bin/macos/utcd"),
                              "--utc", str(UTC / "bin/macos/utc"),
                              "--laravel-rates", str(API)]
            if variant == "budget":
                helper_command.append("--budget")
            log.write("cwd=" + str(UTC_TESTS) + "\n")
            log.write("command=" + json.dumps(helper_command) + "\n")
            log.write("env_overlay=" + json.dumps({
                "PYTHON": sys.executable, "PHP": os.environ.get("PHP", "php"),
                "OPENSSL": os.environ.get("OPENSSL", "openssl"),
                "HOME": str(home), "TMPDIR": str(temp_root),
                "MYNET_P66_PAIR_VARIANT": variant,
                "MYNET_P66_API": str(API), "MYNET_P66_UTC": str(UTC)}) + "\n")
            log.write("start_utc=" + time.strftime("%FT%TZ", time.gmtime(start)) +
                      "\ntimeout_seconds=600\n")
            log.flush()

            if not missing:
                exit_code = 0
                tempfile.mkdtemp = capture_root_create
                shutil.rmtree = capture_before_remove
                e2e.launch = capture_process_launch
                e2e.Harness.start = capture_client_start
                e2e.free_port = capture_port
                rate_fixture.LaravelRateSource = InventoryLaravelRateSource
                if variant in {"gui", "takeover"}:
                    def run_with_gui_probe(run_root, args, stack):
                        if variant == "gui":
                            args.gnb_probe = gui_probe
                            e2e.verify_bidir_udp = capture_verify_bidir_udp
                        else:
                            args.gnb_probe = takeover_probe
                        return real_e2e_run(run_root, args, stack)
                    e2e.run = run_with_gui_probe
                sys.argv = helper_command[1:]
                def on_timeout(_signum, _frame):
                    raise TimeoutError(f"real Core pair {variant} test exceeded 600 seconds")

                previous_alarm = signal.signal(signal.SIGALRM, on_timeout)
                signal.alarm(600)
                try:
                    e2e.main()
                except BaseException:
                    exit_code = 1
                    traceback.print_exc(file=log)
                finally:
                    signal.alarm(0)
                    signal.signal(signal.SIGALRM, previous_alarm)
                    tempfile.mkdtemp = real_mkdtemp
                    shutil.rmtree = real_rmtree
                    e2e.launch = real_launch
                    e2e.Harness.start = real_harness_start
                    e2e.free_port = real_free_port
                    rate_fixture.LaravelRateSource = real_rate_source
                    e2e.run = real_e2e_run
                    e2e.verify_bidir_udp = real_verify_bidir_udp
            else:
                log.write("BLOCKED missing dependencies=" + json.dumps(missing) + "\n")

            if variant == "gui" and gui_facts:
                log.write("helper_build_command=" + json.dumps(helper_build_command) + "\n")
                log.write("gui_command=" + json.dumps(gui_facts.get("vitest_command", [])) + "\n")
                log.write("gui_elapsed_seconds=" + str(gui_facts.get("vitest_elapsed_seconds")) +
                          " exit_code=" + str(gui_facts.get("vitest_exit")) + "\n")
                for line in gui_facts.get("vitest_summary", []):
                    log.write("vitest_summary=" + line + "\n")

            if run_root is not None and run_root.exists():
                if not facts:
                    try:
                        facts = safe_runtime_facts(run_root, tracked)
                    except Exception as error:
                        log.write("sanitized_metrics_capture_error=" + type(error).__name__ + "\n")
                real_rmtree(run_root)
                log.write("retained_test_tree_cleanup=removed\n")
            live = [proc.pid for proc in tracked if proc.poll() is None]
            if live:
                for proc in tracked:
                    if proc.poll() is None:
                        try:
                            proc.terminate()
                            proc.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            proc.wait(timeout=5)
                log.write("unexpected_live_child_pids=" + json.dumps(live) + "\n")
                exit_code = 1
            log.write("end_utc=" + time.strftime("%FT%TZ", time.gmtime()) +
                      "\nexit_code=" + str(exit_code) + "\n")
            log.flush()
    finally:
        sys.stdout, sys.stderr = original_stdout, original_stderr
        tempfile.mkdtemp = real_mkdtemp
        shutil.rmtree = real_rmtree
        e2e.launch = real_launch
        e2e.Harness.start = real_harness_start
        e2e.free_port = real_free_port
        rate_fixture.LaravelRateSource = real_rate_source
        e2e.run = real_e2e_run
        e2e.verify_bidir_udp = real_verify_bidir_udp
        os.environ.pop("HOME", None)
        os.environ.pop("TMPDIR", None)
        if original_home is not None:
            os.environ["HOME"] = original_home
        if original_tmpdir is not None:
            os.environ["TMPDIR"] = original_tmpdir

    (evidence / "runtime-facts.json").write_text(json.dumps(facts, indent=2) + "\n")
    after = [git_snapshot(repo) for repo in repos]
    (evidence / "after.json").write_text(json.dumps(after, indent=2) + "\n")
    if variant == "budget":
        markers = ["PASS Step 1:", "PASS Step 2:",
                   "PASS shared 12 Mbps across two Relays, directional bytes and lost API ACK",
                   "PASS Core crash and restart preserve cumulative allocations",
                   "PASS finite period finalized, unlimited period still metered and limited",
                   "PASS Relay failover, re-registration and cross-period API reconciliation",
                   "PASS API grace, nonbillable excess, both Pairs stopped, and new period recovery"]
    elif variant == "rate":
        markers = ["PASS Step 1:", "PASS Step 2:",
                   "PASS 1 Mbps Pair throttled, 150 unique 900-byte payloads",
                   "PASS managed mTLS snapshot to both live Relay rate buckets; both pairs still forward",
                   "PASS zero stops only the exhausted pair; empty snapshot stops the remaining pair"]
    elif variant in {"gui", "takeover"}:
        markers = ["PASS Step 1:", "PASS Step 2:",
                   "PASS GUI localApi enabled two real Agent managers and stopped both processes",
                   "PASS same pair forwarded distinct payloads in both directions while managers ran",
                   "PASS Laravel empty snapshot revoked both live Relay lanes while original manager PIDs remained active",
                   "PASS distinct post-revoke probes delivered zero packets in either direction"]
        if variant == "takeover":
            markers.append("PASS runtime manager takeover restored bidirectional payloads")
    output = log_path.read_text(errors="replace")
    found = [marker for marker in markers if marker in output]
    lease_rows = facts.get("endpoint_lease_install_lines", [])
    lease_set = {(row["endpoint"], row["pair_id"], row["pair_gen"], row["side"])
                 for row in lease_rows}
    expected_leases = {("n178", 1001, 1, 0), ("n182", 1001, 1, 1),
                       ("n178", 1002, 1, 0), ("mac", 1002, 1, 1)}
    pairs = facts.get("pairs", [])
    usage = facts.get("usage_rows", [])
    usage_pairs = {row[3] for row in usage if len(row) >= 10}
    usage_identity = {(row[0], row[3], row[4]) for row in usage if len(row) >= 10}
    usage_summary_identity = {(row[0], row[1], row[2])
                              for row in facts.get("usage_summaries", []) if len(row) >= 11}
    approvals = facts.get("approvals", [])
    approvals_revoked = (len(approvals) == 4 and all(row[0] == 1 and row[4] == "revoked"
                                                     for row in approvals) and
                         {row[2] for row in approvals} == {1001, 1002})
    has_both_pair_ids = {1001, 1002}.issubset(usage_pairs)
    same_tenant_gen = {(1, 1001, 1), (1, 1002, 1)}.issubset(usage_identity)
    summaries_match = {(1, 1001, 1), (1, 1002, 1)}.issubset(usage_summary_identity)
    bidirectional_bytes = all(sum(row[6] for row in usage if row[3] == pair) > 0 and
                              sum(row[7] for row in usage if row[3] == pair) > 0
                              for pair in (1001, 1002)) if usage else False
    common_facts_ok = (expected_leases.issubset(lease_set) and
                       {row.get("pair_id") for row in pairs} == {1001, 1002} and
                       all(isinstance(row.get("pair_gen"), int) and row["pair_gen"] >= 1
                           for row in pairs) and
                       not [p for p in facts.get("processes", []) if p["waited_exit_code"] is None])
    if variant == "budget":
        facts_ok = (common_facts_ok and has_both_pair_ids and same_tenant_gen and
                    summaries_match and bidirectional_bytes)
    elif variant == "rate":
        rates = [facts.get("relay_status", {}).get(relay, {}).get("pair_rate_limited", 0)
                 for relay in ("data1", "data2")]
        facts_ok = common_facts_ok and approvals_revoked and any(
            isinstance(value, (int, float)) and value > 0 for value in rates)
    else:
        helpers = facts.get("gui_runtime", {}).get("helpers", [])
        gui_ok = (len(helpers) == 2 and all(
            row.get("helper_exit") == 0 and row.get("status", {}).get("enabled") is False and
            row.get("status", {}).get("running") is False and
            len(row.get("status", {}).get("observed_pids", [])) == 1 for row in helpers) and
            facts.get("gui_runtime", {}).get("unique_payload_ab") is True and
            facts.get("gui_runtime", {}).get("unique_payload_ba") is True and
            facts.get("gui_runtime", {}).get("manager_children_stopped") is True and
            facts.get("gui_runtime", {}).get("policy_snapshot_revoked") is True and
            facts.get("gui_runtime", {}).get("relay_revoked_after", [0, 0])[0] >
            facts.get("gui_runtime", {}).get("relay_revoked_before", [0, 0])[0] and
            facts.get("gui_runtime", {}).get("relay_revoked_after", [0, 0])[1] >
            facts.get("gui_runtime", {}).get("relay_revoked_before", [0, 0])[1] and
            facts.get("gui_runtime", {}).get("manager_pids_before") ==
            facts.get("gui_runtime", {}).get("manager_pids_after") and
            facts.get("gui_runtime", {}).get("denied_ab_delivered") == 0 and
            facts.get("gui_runtime", {}).get("denied_ba_delivered") == 0 and
            facts.get("gui_runtime", {}).get("vitest_exit") == 0)
        facts_ok = common_facts_ok and gui_ok
        if variant == "takeover":
            runtime = facts.get("gui_runtime", {})
            facts_ok = (facts_ok and approvals_revoked and bool(runtime.get("replacement_matches"))
                        and len(runtime.get("retired", {})) == 2
                        and any("Tests  1 passed (1)" in line for line in runtime.get("vitest_summary", [])))
    passed = (exit_code == 0 and len(found) == len(markers) and facts_ok
              and before == after and run_root is not None and not run_root.exists())

    artifact_paths = [Path(__file__), UTC_TESTS / "test_multi_control_edge_rendezvous.py",
                      UTC_TESTS / "managed_rate_fixture.py", UTC_TESTS / "test_control_data_separation.py",
                      ROOT / "cmd/mynetd/p66_gui_utc_manager_helper_test.go",
                      GUI / "src/services/local/__tests__/p66GuiManagerRuntime.integration.test.ts",
                      API / "tests/fixtures/utc-core-sync.php", API / "tests/Schema/UtcModule.php",
                      UTC / "bin/macos/utc-core", UTC / "bin/macos/utc-edge",
                      UTC / "bin/macos/utc", UTC / "bin/macos/utcd"]
    if (evidence / "mynetd.test").is_file():
        artifact_paths.append(evidence / "mynetd.test")
    artifacts = {str(path): hashlib.sha256(path.read_bytes()).hexdigest()
                 for path in artifact_paths if path.is_file()}
    (evidence / "artifact-sha256.json").write_text(json.dumps(artifacts, indent=2) + "\n")
    index = ["# P66 real Core pair budget/revocation evidence", "", "## Result",
             f"- {'PASS' if passed else 'FAIL'} real pair {variant} variant; exit={exit_code}; "
             f"required markers={len(found)}/{len(markers)}; lease sides={len(lease_set)}/4; "
             f"usage rows={len(usage)}; usage pair IDs={sorted(usage_pairs)}; "
             f"approvals revoked={approvals_revoked}.",
             f"- Raw output: {log_path}",
             f"- Sanitized live run facts: {evidence / 'runtime-facts.json'}", "", "## Contract exercised",
             "- Real Laravel Core-sync logic on isolated SQLite tenant 1 publishes same-tenant pairs 1001/1002 at pair_gen=1.",
             "- Real Core, two Ctrl Edges, two Data Relays and three utcd endpoints establish signed pair materials. Endpoint logs must show both sides for each pair at the same ID/generation.",
             ("- Budget mode checks Core/API directional usage rows and signed summaries for both pairs, budget period rollover, grace handling and exhaustion."
              if variant == "budget" else
              ("- Rate mode checks unique 900-byte payloads, Pair 1001 1 Mbps throttling, pair 1002 zero-byte revocation and empty-snapshot revocation."
               if variant == "rate" else
               "- GUI mode starts n178 and n182 through real localApi actions into separate Agent managers, observes each manager-owned utcd PID, sends distinct bidirectional payloads while both run, then stops both through putUtcAcceleration(false). Core pair policy is preapproved in isolated tenant 1 by the Laravel fixture.")),
             "- Sanitized API/Core usage rows and approval state are captured without certificates or private material.",
             "", "## Recovery and input", f"- Four-repository before/after state identical: {before == after}.",
             f"- Temporary Core/API/test tree cleanup: {'removed' if run_root is None or not run_root.exists() else 'FAILED'}.",
             "- Child process handles were waited; any surviving PID makes the case fail.",
             f"- Start UTC {time.strftime('%FT%TZ', time.gmtime(start))}; end UTC {time.strftime('%FT%TZ', time.gmtime())}.",
             "- Inputs and changed-file hashes: inputs.json, after.json. Artifact hashes: artifact-sha256.json."]
    (evidence / "INDEX.md").write_text("\n".join(index) + "\n")
    original_stdout.write(str(evidence / "INDEX.md") + "\n")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
