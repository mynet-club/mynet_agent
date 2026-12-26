#!/usr/bin/env bash
set -uo pipefail
umask 077

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
GUI="${MYNET_P66_GUI:-$ROOT/../mynet_gui}"
API="${MYNET_P66_API:-$ROOT/../mynet_api}"
UTC="${MYNET_P66_UTC:-$ROOT/../mynet_utc}"
EVID="$(mktemp -d "${TMPDIR:-/tmp}/p66actions.XXXXXXXX")" || exit 1
chmod 700 "$EVID"

python3 - "$EVID" "$ROOT" "$GUI" "$API" "$UTC" <<'PY'
import hashlib, json, os, pathlib, re, shutil, signal, subprocess, sys, time

evid, root, gui, api, utc = map(pathlib.Path, sys.argv[1:])
started = time.time()
records = []

def command(name, cwd, argv, env, timeout=180):
    log = evid / (name + '.log')
    rc = 125
    with log.open('x', encoding='utf-8') as f:
        f.write('cwd=' + str(cwd) + '\ncommand=' + json.dumps(argv) + '\nenv_overlay=' + json.dumps(env) + '\nstart_utc=' + time.strftime('%FT%TZ', time.gmtime()) + '\n')
        f.flush()
        process = subprocess.Popen(argv, cwd=cwd, env={**os.environ, **env}, stdin=subprocess.DEVNULL,
                                   stdout=f, stderr=subprocess.STDOUT, start_new_session=True)
        f.write('process_group=' + str(process.pid) + '\n')
        try:
            f.flush()
            rc = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            rc = 124
            f.write('timeout_seconds=' + str(timeout) + '\n')
            try:
                os.killpg(process.pid, signal.SIGTERM)
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
            except ProcessLookupError:
                process.wait()
        f.write('end_utc=' + time.strftime('%FT%TZ', time.gmtime()) + '\nexit_code=' + str(rc) + '\n')
    records.append((name, rc, str(log)))
    return rc, log

def snapshot(repo):
    def out(args):
        return subprocess.run(args, cwd=repo, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, text=True).stdout.strip()
    paths = (out(['git','diff','HEAD','--name-only']) + '\n' + out(['git','ls-files','--others','--exclude-standard'])).splitlines()
    hashes = {p: hashlib.sha256((repo / p).read_bytes()).hexdigest() for p in paths if p and (repo / p).is_file()}
    return {'repo': str(repo), 'head': out(['git','rev-parse','HEAD']), 'status': out(['git','status','--short']),
            'diff_stat': out(['git','diff','HEAD','--stat']), 'worktree_sha256': hashes}

repos = [root, gui, api, utc]
before = [snapshot(repo) for repo in repos]
(evid/'inputs.json').write_text(json.dumps(before, indent=2)+'\n')

utcd = pathlib.Path(os.environ.get('MYNET_UTCD_CHECK_BINARY', str(utc / 'bin/macos/utcd')))
base_env = {'MYNET_P66_API': str(api), 'MYNET_P66_GUI': str(gui), 'MYNET_P66_UTC': str(utc),
            'MYNET_UTCD_CHECK_BINARY': str(utcd), 'HOME': str(evid / 'home')}
phpunit = api / 'vendor/bin/phpunit'
vitest = gui / 'node_modules/.bin/vitest'
missing = [str(path) for path in (phpunit, vitest, utcd) if not path.is_file()]
utc_inputs = [utc / 'bin/macos/utc-core', utc / 'bin/macos/utc-edge', utc / 'bin/macos/utc',
              utc / 'tests/test_p8_19_isolated_e2e.py', utc / 'tests/test_personal_relay_e2e.py']
include_utc = os.environ.get('MYNET_P66_RUNTIME_SEGMENTS') == '1'
(evid / 'home').mkdir(mode=0o700)
if missing:
    records.append(('same-db-pair-chain', 125, 'BLOCKED: missing required isolated test dependency path(s): ' + ', '.join(missing)))
else:
    runtime_prefix = evid / 'runtime-prefix'
    runtime_bin = runtime_prefix / 'bin'
    runtime_bin.mkdir(parents=True, mode=0o700)
    shutil.copy2(utcd, runtime_bin / 'utcd')
    (runtime_bin / 'utcd').chmod(0o700)
    base_env['MYNET_PREFIX'] = str(runtime_prefix)
    command('same-db-pair-chain', root,
            ['go','test','-count=1','-timeout=220s','-v','-run','^(TestP66GUIAxiosPairsThroughSingleLaravelProcess|TestUTCManagerFailedSpawnIsNotRunning)$','./cmd/mynetd'],
            base_env, 235)
if include_utc:
    utc_env = {'HOME': str(evid / 'home'), 'PYTHONUNBUFFERED': '1'}
    p819_args = ['python3','-u',str(utc/'tests/test_p8_19_isolated_e2e.py'),
                 '--core-runner',str(utc/'bin/macos/utc-core'),'--edge-runner',str(utc/'bin/macos/utc-edge'),
                 '--grant-runner',str(utc/'bin/macos/utc'),'--utcd',str(utc/'bin/macos/utcd'),
                 '--utc',str(utc/'bin/macos/utc'),'--api-dir',str(api)]

    personal_args = ['python3','-u',str(utc/'tests/test_personal_relay_e2e.py'),
                     '--core-runner',str(utc/'bin/macos/utc-core'),'--edge-runner',str(utc/'bin/macos/utc-edge'),
                     '--utcd-runner',str(utc/'bin/macos/utcd'),'--grant-runner',str(utc/'bin/macos/utc')]
    for name, args, timeout, script in [
            ('utc-core-relay-isolated-e2e', p819_args, 600, utc_inputs[3]),
            ('utc-personal-relay-live-limit-revoke', personal_args, 300, utc_inputs[4])]:
        missing = [str(p) for p in [*utc_inputs[:3], script, utc / 'bin/macos/utcd'] if not p.is_file()]
        if missing:
            records.append((name, 125, 'missing: ' + ', '.join(missing)))
        else:
            command(name, root, args, utc_env, timeout)

case_checks = []
name = 'same-db-pair-chain'
for test_name in ['TestP66GUIAxiosPairsThroughSingleLaravelProcess', 'TestUTCManagerFailedSpawnIsNotRunning']:
    log = evid / (name + '.log')
    if log.exists():
        output = log.read_text(errors='replace')
        passed = re.findall(r'^--- PASS: (\S+)', output, re.M)
        failed = re.findall(r'^--- FAIL: (\S+)', output, re.M)
        skipped = re.findall(r'^--- SKIP: (\S+)', output, re.M)
        package_ok = re.search(r'^ok\s+github.com/mynet-club/mynet_agent/cmd/mynetd\s', output, re.M)
        # The same Vitest file has mutually exclusive normal and runtime cases.
        # Only the named normal case may pass in this same-database run.
        summaries = re.findall(r'nested Vitest summary: (.+)$', output, re.M)
        vitest_ok = len(summaries) == 1 and re.fullmatch(
            r'✓ .*?p66UtcPairChain\.integration\.test\.ts > P66 GUI to one Laravel pair database > '
            r'pairs A-B idempotently, syncs, adds A-C, then revokes both peers in order'
            r'(?: \d+ms)? \| Test Files\s+1 passed \(1\) \| Tests\s+1 passed(?: \(1\)| \| 1 skipped \(2\))',
            summaries[0])
        php_ok = re.search(r'nested PHPUnit command=.* exit=0', output) and re.search(r'nested Laravel PHPUnit summary: OK \(1 test, [1-9][0-9]* assertions\)', output)
        quota_ok = 'default=100 Mbps/1000000000000000 bytes explicit=250 Mbps/2000000000000000 bytes' in output and 'ensure_calls=2 policy_count=2' in output
        # Survival for a few milliseconds is not evidence of a connection.
        executor_ok = re.search(r'remaining-C utcd process: connection_observed=true process_ready=true repeat_same_pid=true canceled=true manager_stopped=true wait=complete process_exited=true listener_released=true', output)
        executor_blocked = 'P66_EXECUTOR_BLOCKED ' in output or 'connection_observed=false' in output
        counts = re.findall(r'action=\w+ peer=\d* cloud=(\w+) applied=(true|false) projected_peers=(\d+)', output)
        expected = [('paired','true','1'), ('paired','true','1'), ('synced','true','1'),
                    ('paired','true','2'), ('paired','true','2'), ('revoked','true','1'),
                    ('not_found','false','1'), ('revoked','true','0')]
        cleanup_ok = 'isolated Laravel home cleanup=removed' in output and 'isolated manager home cleanup=removed' in output
        snapshot_match = re.search(r'non-empty utcd --check states=\[([^]]+)\]', output)
        snapshots_ok = snapshot_match and len(snapshot_match.group(1).split()) == 6 and 'revoke:3764021915150631' in snapshot_match.group(1) and 'action=revoke peer=3764021915150631 cloud=revoked applied=true projected_peers=1' in output
        named_ok = passed.count(test_name) == 1 and not failed and not skipped and package_ok and 'exit_code=0\n' in output
        if test_name == 'TestP66GUIAxiosPairsThroughSingleLaravelProcess':
            starts = re.findall(r'utcd started pid=(\d+)', output)
            exits = re.findall(r'utcd exited pid=(\d+)', output)
            named_ok = (named_ok and cleanup_ok and counts == expected and vitest_ok and php_ok and quota_ok
                        and snapshots_ok and executor_ok and len(starts) == 1 and starts == exits)
        else:
            named_ok = named_ok and 'utcd start error:' in output
        state = 'PASS' if named_ok else 'FAIL'
        test_name += f' PASS={passed.count(test_name)} FAIL={failed.count(test_name)} SKIP={skipped.count(test_name)}'
    else:
        state = 'BLOCKED' if any(item[0] == name and item[1] == 125 for item in records) else 'FAIL'
        test_name += ' PASS=0 FAIL=0 SKIP=0'

    case_checks.append((test_name, state))
    if state == 'FAIL': records.append(('named-case-assertion-'+test_name, 1, 'expected named Go test PASS record not found'))

for name, required in [('utc-core-relay-isolated-e2e', [f'PASS Step {i}:' for i in range(1, 9)] + ['JSON_REPORT=']),
                       ('utc-personal-relay-live-limit-revoke', [f'PASS step{i}:' for i in range(1, 6)] + ['INFO step4: bandwidth limiter received='])]:
    if not include_utc:
        continue
    record = next((r for r in records if r[0] == name), None)
    log = evid / (name + '.log')
    output = log.read_text(errors='replace') if log.exists() else ''
    present = [marker for marker in required if marker in output]
    rc = record[1] if record else 125
    passed_case = rc == 0 and len(present) == len(required)
    case_checks.append((f'{name} markers={len(present)}/{len(required)}', 'PASS' if passed_case else ('BLOCKED' if rc == 125 else 'FAIL')))
    if not passed_case and rc != 125:
        records.append(('named-case-assertion-'+name, 1, f'missing required output markers {sorted(set(required) - set(present))}'))

after = [snapshot(repo) for repo in repos]
(evid/'after.json').write_text(json.dumps(after, indent=2)+'\n')
restored = before == after
artifact_files = [root/'scripts/test_p66_utc_pair_chain.sh', root/'cmd/mynetd/p66_utc_action_through_localapi_test.go',
                  gui/'src/services/local/__tests__/p66UtcPairChain.integration.test.ts',
                  api/'app/Modules/Utc/tests/Feature/P66PairActionBridgeTest.php', utcd,
                  utc/'tests/test_p8_19_isolated_e2e.py', utc/'tests/test_personal_relay_e2e.py',
                  utc/'bin/macos/utc-core', utc/'bin/macos/utc-edge', utc/'bin/macos/utc']
artifacts = {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in artifact_files if p.is_file()}
(evid/'artifact-sha256.json').write_text(json.dumps(artifacts, indent=2)+'\n')

lines = ['# P66pairs focused same-database evidence', '', '## Results']
for name, rc, path in sorted(records, key=lambda item: 0 if item[1] not in (0,125) else 1):
    state = 'PASS' if rc == 0 else ('BLOCKED' if rc == 125 else 'FAIL')
    lines.append(f'- {state} {name}; exit={rc}; evidence={path}')
lines += ['', '## Named cases']
lines.extend(f'- {state} {test_name}' for test_name,state in case_checks)
lines += ['', '## Expected assertions (only verified for passing cases)',
          '- GUI uses the real `localApi.utcAction` with Axios HTTP adapter against a real 127.0.0.1 ServeListener.',
          '- The GUI obtains an HttpOnly session cookie by GET, then sends same-origin actions through Axios over loopback.',
          '- Go localapi dispatches through authenticated UTCActionClient and provision Execute. The JSONL adapter sends each request to its Laravel route in the same PHPUnit process. Core transport is simulated.',
          '- One PHPUnit process and SQLite :memory: database handle the complete pair chain; every recorded non-empty projection is checked by utcd --check.',
          '- GUI enable twice must keep one manager-owned child. GUI disable must stop it and release the loopback probe. Last revoke archives the projection and retains refs.',
          '', '## Recovery and inputs',
          f'- Start UTC {time.strftime("%FT%TZ", time.gmtime(started))}',
          f'- End UTC {time.strftime("%FT%TZ", time.gmtime())}',
          f'- Worktree state recovery: {"PASS" if restored else "FAIL"}; before/after HEAD and status in inputs.json and after.json.',
          '- Changed worktree file hashes are recorded in inputs.json. The artifact list hashes the new Go, GUI, API, runner and utcd inputs.',
          f'- Separate Core/Relay fixtures requested: {include_utc}. These do not share the GUI session.']
(evid/'INDEX.md').write_text('\n'.join(lines)+'\n')
sys.exit(1 if not restored or any(rc != 0 for _,rc,_ in records) else 0)
PY
rc=$?
printf '%s\n' "$EVID/INDEX.md"
exit "$rc"
