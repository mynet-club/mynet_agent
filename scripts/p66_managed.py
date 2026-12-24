"""Managed self-service extension to the P6.6 loopback runner."""
import json
import os
import re
import signal
import subprocess
import sqlite3
import time

import managed_rate_fixture
import test_multi_control_edge_rendezvous as utc


class ManagedPair:
    def __init__(self, evidence, ports):
        self.evidence, self.ports = evidence, ports
        self.events = (evidence / "chain.jsonl").open("x", buffering=1)
        self.active, self.revoked = {}, set()
        self.a, self.b = utc.open_udp_sock(), utc.open_udp_sock()
        self.go = None

    def record(self, event, **data):
        print(json.dumps(dict(time=time.time(), event=event, **data)), file=self.events)

    def wait(self, name, check, seconds=25):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            result = check()
            if result:
                return result
            if self.go and self.go.poll() is not None:
                raise RuntimeError(f"Go exited before {name}")
            time.sleep(.08)
        raise TimeoutError(name)

    def configure(self, root, env):
        self.root = root
        self.edges = []
        ssl = os.environ.get("OPENSSL", "openssl")
        for eid, name, region, port, epoch in zip(
                (10, 11, 1, 2), ("ctrl1", "ctrl2", "data1", "data2"),
                ("r0", "r3", "r1", "r2"), self.ports[2:6], (40, 43, 41, 42)):
            self.edges.append(dict(edge_id=eid, pool_id=region, region=region,
                                   address="127.0.0.1", port=port, endpoint=f"127.0.0.1:{port}",
                                   descriptor_digest=utc.DIGEST_HEX, cert_epoch=epoch, sort_order=eid,
                                   spki_sha256_current=utc.spki(ssl, root, name)))
        grant = str(utc.__file__).rsplit("/tests/", 1)[0] + "/bin/macos/utc"
        self.public = utc.public_key(grant, utc.SEED_HEX)
        self.relay = utc.public_key(grant, utc.RELAY_SEED_HEX)
        pin = self.edges[0]["spki_sha256_current"]
        control = dict(url=self.edges[0]["endpoint"], server_pin=pin, edge_pin=pin,
                       issuer=utc.ISSUER, key_id=utc.KEY_ID, relay_pin=pin, relay_public=self.relay,
                       core_public_key=self.public, core_ticket_public=self.public)
        env.update(MYNET_P66_RUNTIME=str(root), MYNET_P66_PORT=str(self.a.getsockname()[1]),
                   MYNET_P66_EDGE_INVENTORY=json.dumps(self.edges), MYNET_P66_CONTROL=json.dumps(control))
        self.record("environment", root=str(root), ports=self.ports[:6], prefix=env["MYNET_PREFIX"],
                    home=env["HOME"], tmp=env["TMPDIR"], mode="testing")

    def observe(self, path, status, response):
        if status != 200 or not response:
            if status >= 400:
                self.record("http_error", path=path, status=status)
            return
        data = json.loads(response)
        if "pairs" not in data:
            return
        for item in data["pairs"]:
            self.active[int(item["pair_id"])] = item
        for item in data.get("revoked_pairs", []):
            self.revoked.add(int(item["pair_id"]))
        self.record("snapshot", path=path, revision=data.get("policy_revision"),
                    pairs=[p["pair_id"] for p in data["pairs"]], revoked=sorted(self.revoked))

    def source(self, root, stack, api, pairs, **kwargs):
        self.start(root)
        self.go = self.process()
        stack.callback(self.stop)
        self.wait("PHP schema", (root / "ready").exists, 90)
        with sqlite3.connect(f"file:{root}/api.sqlite?mode=ro", uri=True, timeout=3) as db:
            assert db.execute("select count(*) from utc_relay_pair_approvals").fetchone() == (0,)
            assert db.execute("select count(*) from utc_relay_inventory").fetchone() == (4,)
        self.record("shared_schema", approvals=0, edges=4)
        (root / "api.log").touch(mode=0o600, exist_ok=False)
        http = self.evidence / "api-http.log"
        http.touch(mode=0o600, exist_ok=False)
        os.symlink(http, root / "api-http.log")
        return managed_rate_fixture.LaravelRateSource(root, stack, api, [], shared=True, observe=self.observe)

    def stop(self):
        if self.go.poll() is None:
            os.killpg(self.go.pid, signal.SIGTERM)
            try:
                self.go.wait(timeout=6)
            except subprocess.TimeoutExpired:
                os.killpg(self.go.pid, signal.SIGKILL)
                self.go.wait(timeout=5)
        self.record("go_exit", code=self.go.returncode)
        self.a.close()
        self.b.close()

    def counters(self):
        return [json.loads((self.root / f"data{i}-state/status").read_text())["data"].get("revoked", 0)
                for i in (1, 2)]

    def applied(self):
        sessions = json.loads((self.root / "core.status").read_text())["session_applied_edges"]
        return [sessions.get(e["spki_sha256_current"], {}).get("generation", 0) for e in self.edges[2:]]

    def probe(self, root, stack, api):
        initial = self.applied()
        (root / "registered").touch(exist_ok=False)
        self.wait("active CoreSync pair", lambda: self.active)
        assert len(self.active) == 1
        pair, item = next(iter(self.active.items()))
        assert pair not in (1001, 1002) and item["max_mbps"] == 100 and item["byte_limit"] == 10**15
        assert {int(item[k]) for k in ("transport_a", "transport_b")} == {3764021915150630, 3764021915150631}
        self.wait("managed policy", lambda: f"pair_id={pair}\n" in (root / "pair.policy").read_text())
        current = root / "core-state" / "pair-issuance" / f"p{pair}" / "current"
        self.wait("Core issuance", current.is_file)
        assert f"published pair {pair} generation 1 window 1" in (root / "core.log").read_text()
        self.record("policy", pair=pair, generation=item["pair_gen"], rate=item["max_mbps"], limit=item["byte_limit"])
        self.wait("Agent enable", lambda: (root / "bind").exists() and (root / "bind").read_text())
        port_a = int((root / "bind").read_text().split(":")[-1])
        port_b = utc.free_udp_ports(1)[0]
        edge = self.edges[1]
        pin = edge["spki_sha256_current"]
        ident = utc.write_private(root / "b.identity", f"certificate={root}/p66-b.pem\nprivate_key={root}/p66-b.key\n")
        trust = utc.write_private(root / "b.trust", f"core_public_key={self.public}\nca={root}/trusted.pem\n")
        material = utc.write_private(root / "b.material",
            f"url={edge['endpoint']}\nca={root}/trusted.pem\n" + ident.read_text() +
            f"server_pin={pin}\nedge_pin={pin}\ncore_ticket_public={self.public}\nissuer={utc.ISSUER}\n"
            f"key_id={utc.KEY_ID}\nrelay_pin={pin}\nrelay_public={self.relay}\n")
        (root / "state-b").mkdir(mode=0o700)
        config = utc.write_private(root / "b.conf",
            f"config_version=3\nidentity_ref={ident}\ntrust_ref={trust}\nmaterial_ref={material}\n"
            f"state_dir={root}/state-b\nedge_candidates={edge['endpoint']}\n"
            f"peer.a.transport_id=3764021915150630\npeer.a.udp_bind=127.0.0.1:{port_b}\n"
            f"peer.a.udp_target=127.0.0.1:{self.b.getsockname()[1]}\n")
        child = utc.launch(stack, [self.utcd, "--config", str(config)], root / "peer.log")
        utc.verify_bidir_udp(self.a, port_a, self.b, port_b, "dynamic", timeout=25)
        logs = [(self.evidence / "go-self-pair.log").read_text(), (root / "peer.log").read_text()]
        sides, matches = set(), set()
        for side, log in enumerate(logs):
            assert f"material bundle installed pair={pair} gen=1 side={side} window=1" in log
            sides.add(side)
            match = re.search(fr"state=START request=\d+ pair={pair} gen=1 match=(\d+)", log)
            assert match, "START"
            matches.add(match[1])
        assert sides == {0, 1} and len(matches) == 1
        pid = int(re.search(r"utcd started pid=(\d+)", logs[0])[1])
        assert f"global rendezvous START pair={pair} gen=1 match={next(iter(matches))} cross_edge=1" in (root / "core.log").read_text()
        owners = []
        for index in range(2):
            relay = (root / f"data{index+1}.log").read_text()
            if all(f"data lane admitted pair={pair} side={i}" in relay for i in (0,1)):
                assert f"pair bandwidth pair={pair} max_mbps=100" in relay
                owners.append(index)
        assert len(owners) == 1
        owner = owners[0]
        self.wait("Relay APPLIED", lambda: self.applied()[owner] > initial[owner])
        applied = self.applied()
        self.record("applied", pair=pair, initial=initial, active=applied, relay=owner+1)
        before = self.counters()
        self.record("traffic", pair=pair, sides=sorted(sides), match=list(matches), pids=[pid, child.pid], ab=900, ba=900)
        (root / "revoke").touch(exist_ok=False)
        self.wait("Relay revoke", lambda: pair in self.revoked and
                  self.counters()[owner] > before[owner] and self.applied()[owner] > applied[owner], 14)
        self.a.settimeout(.05)
        self.b.settimeout(.05)
        for _ in range(12):
            for sender, port, receiver in ((self.a, port_a, self.b), (self.b, port_b, self.a)):
                payload = os.urandom(900)
                sender.sendto(payload, ("127.0.0.1", port))
                try:
                    receiver.recv(2048)
                except TimeoutError:
                    continue
                raise AssertionError("payload delivered after revoke")
        os.kill(pid, 0)
        assert child.poll() is None
        self.record("denied", pair=pair, before=before, after=self.counters(), applied=self.applied(),
                    live_pids=[pid,child.pid], sent=[12,12], received=[0,0])
        (root / "denied").touch(exist_ok=False)
        self.finish(root, stack)
