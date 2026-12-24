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
import hashlib, json, os, pathlib, re, subprocess, sys, time

evid, root, gui, api, utc = map(pathlib.Path, sys.argv[1:])
started = time.time()
records = []

def command(name, cwd, argv, env, timeout=180):
    log = evid / (name + '.log')
    rc = 125
    with log.open('x', encoding='utf-8') as f:
        f.write('cwd=' + str(cwd) + '\ncommand=' + json.dumps(argv) + '\nenv_overlay=' + json.dumps(env) + '\nstart_utc=' + time.strftime('%FT%TZ', time.gmtime()) + '\n')
        f.flush()
        try:
            result = subprocess.run(argv, cwd=cwd, env={**os.environ, **env}, stdin=subprocess.DEVNULL,
                                    stdout=f, stderr=subprocess.STDOUT, timeout=timeout)
            rc = result.returncode
        except subprocess.TimeoutExpired:
            rc = 124
            f.write('timeout_seconds=' + str(timeout) + '\n')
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
            'MYNET_UTCD_CHECK_BINARY': str(utcd)}
command('manager-revoke-state-recovery', root,
        ['go','test','-count=1','-timeout=170s','-v','-run','^TestP66AuthenticatedRevokeThroughLocalAPIAndManager$','./cmd/mynetd'], base_env, 180)

phpunit = api / 'vendor/bin/phpunit'
vitest = gui / 'node_modules/.bin/vitest'
missing = [str(path) for path in (phpunit, vitest, utcd) if not path.is_file()]
if missing:
    records.append(('gui-axios-laravel-bridge', 125, 'BLOCKED: missing required isolated test dependency path(s): ' + ', '.join(missing)))
else:
    command('gui-axios-laravel-bridge', root,
            ['go','test','-count=1','-timeout=170s','-v','-run','^TestP66GUIAxiosToServeListenerLaravelBridge$','./cmd/mynetd'],
            base_env, 180)

case_checks = []
for name, test_name in [('manager-revoke-state-recovery','TestP66AuthenticatedRevokeThroughLocalAPIAndManager'),
                        ('gui-axios-laravel-bridge','TestP66GUIAxiosToServeListenerLaravelBridge')]:
    log = evid / (name + '.log')
    if log.exists():
        output = log.read_text(errors='replace')
        passed = re.findall(r'^--- PASS: (\S+)', output, re.M)
        failed = re.findall(r'^--- FAIL: (\S+)', output, re.M)
        skipped = re.findall(r'^--- SKIP: (\S+)', output, re.M)
        package_ok = re.search(r'^ok\s+github.com/mynet-club/mynet_agent/cmd/mynetd\s', output, re.M)
        state = 'PASS' if passed == [test_name] and not failed and not skipped and package_ok and 'exit_code=0\n' in output else 'FAIL'
        test_name += f' PASS={len(passed)} FAIL={len(failed)} SKIP={len(skipped)}'
    else:
        state = 'SKIP'
    case_checks.append((test_name, state))
    if state == 'FAIL': records.append(('named-case-assertion-'+test_name, 1, 'expected named Go test PASS record not found'))

after = [snapshot(repo) for repo in repos]
(evid/'after.json').write_text(json.dumps(after, indent=2)+'\n')
restored = before == after
artifact_files = [root/'scripts/test_p66_utc_actions.sh', root/'cmd/mynetd/p66_utc_action_through_localapi_test.go',
                  gui/'src/services/local/__tests__/p66UtcBridge.integration.test.ts', utcd]
artifacts = {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in artifact_files if p.is_file()}
(evid/'artifact-sha256.json').write_text(json.dumps(artifacts, indent=2)+'\n')

lines = ['# P66actions focused bridge evidence', '', '## Results']
for name, rc, path in sorted(records, key=lambda item: 0 if item[1] not in (0,125) else 1):
    state = 'PASS' if rc == 0 else ('BLOCKED' if rc == 125 else 'FAIL')
    lines.append(f'- {state} {name}; exit={rc}; evidence={path}')
lines += ['', '## Named cases']
lines.extend(f'- {state} {test_name}' for test_name,state in case_checks)
lines += ['', '## Expected assertions (only verified for passing cases)',
          '- GUI uses the real `localApi.utcAction` with Axios HTTP adapter against a real 127.0.0.1 ServeListener.',
          '- The GUI obtains an HttpOnly session cookie by GET, sends it with exact same-origin Origin on enroll and sync POSTs, and checks both outcomes.',
          '- Go localapi dispatches through authenticated UTCActionClient and provision Execute. client-enroll runs the existing Laravel PHPUnit CSR/FD3 bridge with a private temporary HOME and SQLite memory DB. The following client-config call uses that test process output.',
          '- The fixture manager begins with no refs, no enabled intent, and no process. After enroll+sync it has refs/config and one peer, while enabled/running remain false.',
          '- The separate revoke fixture starts with persisted enabled=true and running=false, then verifies action disable, persisted false, and disabled state after manager restart.',
          '- No cloud endpoint, online node, or persistent utcd service is launched. The real utcd binary is invoked once with `--check --config` against the temporary manager projection.',
          '', '## Recovery and inputs',
          f'- Start UTC {time.strftime("%FT%TZ", time.gmtime(started))}',
          f'- End UTC {time.strftime("%FT%TZ", time.gmtime())}',
          f'- Worktree state recovery: {"PASS" if restored else "FAIL"}; before/after HEAD and status in inputs.json and after.json.',
          '- Changed worktree file hashes are recorded in inputs.json. Focused test artifacts are listed in artifact-sha256.json.',
          '- The runner does not execute standalone GUI or PHPUnit suites. The Laravel PHPUnit process runs only inside the named Go→GUI bridge test.']
(evid/'INDEX.md').write_text('\n'.join(lines)+'\n')
sys.exit(1 if not restored or any(rc != 0 for _,rc,_ in records) else 0)
PY
rc=$?
printf '%s\n' "$EVID/INDEX.md"
exit "$rc"
