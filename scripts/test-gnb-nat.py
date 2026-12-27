"""Run under unshare -n on a disposable Linux build host. No host routes."""
import argparse
import os
import re
from pathlib import Path
import shutil
import socket
import subprocess as sp
import tempfile
import time


class Service:
    """Exercise the installed unit's driver-run command in a transient network lab."""

    def __init__(self, root, keeper, agent, client, peer):
        self.root = root
        self.keeper = keeper
        self.namespace = f'/proc/{keeper}/ns/net'
        self.name = 'mynet-lab-' + root.name + '.service'
        self.active = root / 'active'
        self.started = False
        shutil.copy2(agent, root / 'mynet')
        for version, source in [('legacy', client), ('beta', peer)]:
            (root / version).mkdir()
            for name in ('gnb', 'gnb_ctl', 'gnb_es', 'gnb_crypto'):
                shutil.copy2(source / name, root / version / name)
        self.active.symlink_to('legacy')

    def check_version(self):
        version = self.active.resolve().name
        banner = sp.check_output([self.active/'gnb', '--version'], text=True,
                                 stderr=sp.STDOUT, timeout=5)
        match = re.search(r'GNB version (?:Dev )?([0-9.]+)\s', banner)
        if not match or match[1] != {'legacy': '1.6.9', 'beta': '1.7.0'}[version]:
            raise RuntimeError('expected legacy 1.6.9 and Beta 1.7.0 suites')

    def start(self):
        self.check_version()
        sp.run(['systemd-run', '--collect', '--unit', self.name,
                '-p', 'NetworkNamespacePath=' + self.namespace, '-p', 'PrivateTmp=yes',
                '-p', 'Restart=always', '-p', 'RestartSec=3', '-p', 'TimeoutStopSec=15',
                '-p', 'RuntimeMaxSec=210', '-p', 'LimitNOFILE=65536',
                '--setenv', f'MYNET_HOME={self.root}', self.root/'mynet', 'utc', 'driver-run',
                '--binary', self.active/'gnb', '-c', self.root/'1', '--systemd'], check=True)
        self.started = True
        self.wait_for_gnb(0)

    def pid(self):
        return int(sp.check_output(['systemctl', 'show', self.name, '-p', 'MainPID',
                                    '--value'], text=True).strip() or 0)

    def wait_for_gnb(self, previous):
        for _ in range(100):
            pid = self.pid()
            try:
                if pid and pid != previous and os.path.samefile(f'/proc/{pid}/exe', self.active/'gnb'):
                    if not os.path.samefile(f'/proc/{pid}/ns/net', self.namespace):
                        raise RuntimeError('unexpected service network namespace')
                    self.current = pid
                    print('PASS running', self.active.resolve().name, pid, flush=True)
                    return
            except FileNotFoundError:
                pass
            time.sleep(.1)
        raise RuntimeError('systemd did not launch expected GNB')

    def poll(self):
        return None if self.pid() == self.current else 1

    def change(self, action):
        if action == 'crash':
            sp.run(['systemctl', 'kill', '--kill-whom=main', '--signal=KILL', self.name],
                   check=True)
        else:
            link = self.root / 'next'
            link.symlink_to('beta' if action == 'upgrade' else 'legacy')
            link.replace(self.active)
            self.check_version()
            sp.run(['systemctl', 'restart', self.name], check=True)
        self.wait_for_gnb(self.current)

    def stop(self):
        if self.started:
            sp.run(['systemctl', 'stop', self.name], check=True)
            links = sp.check_output(['nsenter', '-t', self.keeper, '-n', 'ip', '-o', 'link'],
                                    text=True)
            if 'natgnb1' in links:
                raise RuntimeError('client TUN still present after service stop')
            print('PASS systemd stop removed client TUN')


def run(client, peer, root, processes, agent=None):
    if (os.geteuid() or os.path.samefile('/proc/self/ns/net', '/proc/1/ns/net')
            or socket.if_nameindex() != [(1, 'lo')]):
        raise SystemExit('Use a fresh, isolated network namespace')
    # The current namespace is the router. Neither endpoint has another NIC.
    def router(*args):
        sp.run(args, check=True)
    endpoints = []
    for i, address in enumerate(['192.168.80', '198.51.100'], 1):
        keeper = sp.Popen(['unshare', '-n', 'sleep', '240'])
        if i == 1:
            client_keeper = str(keeper.pid)
        processes.append(keeper)
        for _ in range(100):
            if not os.path.samefile('/proc/self/ns/net', f'/proc/{keeper.pid}/ns/net'):
                break
            time.sleep(.02)
        else:
            raise RuntimeError('endpoint namespace not isolated')
        ns = ['nsenter', '-t', str(keeper.pid), '-n']
        endpoints.append(ns)
        local, remote = f'router{i}', f'client{i}'
        router('ip', 'link', 'add', 'name', local, 'type', 'veth', 'peer', 'name', remote)
        router('ip', 'link', 'set', remote, 'netns', str(keeper.pid))
        router('ip', 'address', 'add', address+'.1/24', 'dev', local)
        router('ip', 'link', 'set', local, 'up')
        for nic in ['lo', remote]:
            router(*ns, 'ip', 'link', 'set', nic, 'up')
        router(*ns, 'ip', 'addr', 'add', address+'.2/24', 'dev', remote)
    router(*endpoints[0], 'ip', 'route', 'add', '198.51.100.0/24', 'via', '192.168.80.1')
    # The server deliberately has no route to the client's internal address.
    Path('/proc/sys/net/ipv4/ip_forward').write_text('1\n')
    sp.run(['nft', '-f', '-'], check=True, input=b"""
table ip lab {
 chain post {
  type nat hook postrouting priority srcnat; policy accept;
  oifname "router2" ip saddr 192.168.80.2 udp sport 39101 counter snat to 198.51.100.1:49101
 }
}
""")
    for i in [1, 2]:
        d = root / str(i)
        (d/'security').mkdir(parents=True)
        (d/'ed25519').mkdir()
        sp.run([client/'gnb_crypto', '-c', '-p', d/f'security/{i}.private',
                '-k', d/f'security/{i}.public'], stdout=sp.DEVNULL, check=True)
        (d/'node.conf').write_text(
            f'nodeid {i}\nsafe-index off\nlisten 3910{i}\nifname natgnb{i}\n'
            f'ctl-block {d}/gnb.map\npid-file {d}/gnb.pid\nipv4-only on\n'
            'unified-forwarding off\nfile-log-level 0\nmtu 1280\n')
        (d/'route.conf').write_text('1|10.156.56.1|255.255.255.0\n2|10.156.56.2|255.255.255.0\n')
        (d/'address.conf').write_text('n|2|198.51.100.2|39102\n' if i == 1 else 'n|1|198.51.100.1|49101\n')
    # Wait for the outbound mapping before the peer sends its first probe.
    # Reverse traffic before SNAT can otherwise claim the translated tuple.
    def translated():
        table = sp.check_output(['nft', 'list', 'chain', 'ip', 'lab', 'post'], text=True)
        return 'counter packets ' in table and 'counter packets 0 ' not in table

    if agent:
        service = Service(root, client_keeper, agent, client, peer)
        processes.append(service)
    for i in [1, 2]:
        if i == 2:
            for _ in range(150):
                if translated():
                    break
                time.sleep(.1)
            else:
                raise RuntimeError('no outbound mapping')
        d = root / str(i)
        os.link(root/str(3-i)/f'security/{3-i}.public', d/f'ed25519/{3-i}.public')
        if agent and i == 1:
            service.start()
            continue
        binary = (client if i == 1 else peer)/'gnb'
        processes.append(sp.Popen([*endpoints[i-1], binary, '-c', d],
                                   stdout=sp.DEVNULL, stderr=sp.DEVNULL))
    check_path(endpoints, processes)
    if agent:
        for action in ('upgrade', 'crash', 'rollback'):
            service.change(action)
            check_path(endpoints, processes)
            print('PASS', action, flush=True)
    if not translated():
        raise RuntimeError('NAT rule was not exercised')
    print('PASS bidirectional TUN through kernel SNAT with port translation')


def check_path(endpoints, processes):
    for attempt in range(60):
        if attempt % 8 == 0:
            print(f"waiting for overlay, attempt {attempt}", flush=True)
        if any(p.poll() is not None for p in processes):
            raise RuntimeError('lab process stopped')
        if sp.run([*endpoints[0], 'ping', '-I', 'natgnb1', '-W1', '-c1', '10.156.56.2'],
                  stdout=sp.DEVNULL, stderr=sp.DEVNULL).returncode == 0:
            break
        time.sleep(.5)
    else:
        raise RuntimeError('no tunneled reply through NAT')
    for i, ns in enumerate(endpoints, 1):
        sp.run([*ns, 'ping', '-I', f'natgnb{i}', '-c5', '-i0.2', '-W1', '-w6',
                f'10.156.56.{3-i}'], check=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('client', type=Path)
    parser.add_argument('peer', type=Path)
    parser.add_argument('--agent', type=Path,
                        help='use a transient systemd client, client=legacy and peer=Beta')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir='/run' if args.agent else None) as temp:
        children = []
        try:
            run(args.client.resolve(), args.peer.resolve(), Path(temp), children, args.agent)
        finally:
            for p in reversed(children):
                if isinstance(p, Service):
                    p.stop()
                    continue
                p.terminate()
                try:
                    p.wait(3)
                except sp.TimeoutExpired:
                    p.kill()
                    p.wait()
