#!/bin/sh
# Run exclusively in a disposable, networkless Alpine container (see below).
set -eu
[ -f /.dockerenv ] && [ ! -e /etc/openwrt_release ] && [ ! -e /usr/sbin/mynet ] || exit 1
# docker run --rm --network none -v "$PWD/mynetd/localapi:/src:ro" alpine:3.20 sh /src/testdata/router-drill.sh
mkdir -p /etc/mynet/conf/online/17/security /etc/init.d /mock /new
export PATH=/mock:$PATH
touch /etc/openwrt_release /etc/mynet/conf/mode.json
key=/etc/mynet/conf/online/17/security/17
dd if=/dev/zero of="$key.private" bs=128 count=1 2>/dev/null
chmod 600 "$key.private"
printf '%064d' 0 >"$key.public"
cat >/mock/jsonfilter <<'MOCK'
#!/bin/sh
case "$*" in
 *mode) echo online;;
 *node_id) echo 17;;
 *state) echo RUNNING;;
 *config_mismatch) echo false;;
 *connected) echo true;;
esac
MOCK
for f in pidof readlink uname curl sleep; do
   printf '#!/bin/sh\necho %s\n' "$(case "$f" in pidof) echo 123;; readlink) echo /usr/sbin/mynetd;; uname) echo x86_64;; *) echo OK;; esac)" >"/mock/$f"
done
chmod +x /mock/*
cat >/etc/init.d/mynetd <<'MOCK'
#!/bin/sh
if [ -e /fail ] && [ "$(cat /usr/sbin/mynetd)" = new ]; then exit 1; fi
MOCK
chmod +x /etc/init.d/mynetd
printf '#!/bin/sh\necho dev\n' >/usr/sbin/mynet
echo old >/usr/sbin/mynetd
printf '#!/bin/sh\necho v2\n' >/new/mynet
echo new >/new/mynetd
chmod +x /usr/sbin/mynet* /new/*
cp /src/openwrt_upgrade.sh /new/worker.sh
hash() { sha256sum "$1" | awk '{print $1}'; }
tar -czf /bundle -C /new mynet mynetd worker.sh
old=$(hash /usr/sbin/mynet)
daemon=$(hash /usr/sbin/mynetd)
cli=$(hash /new/mynet)
new=$(hash /new/mynetd)
worker=$(hash /new/worker.sh)
ident=
run() {
    set -- "$1" "$2" "$ident" "$old" "$daemon" "$cli" "$new" v2 "$worker"
    { base64 /new/worker.sh | tr -d '\n'; echo; if [ "$1" = apply ]; then cat; fi; } | (
        IFS= read -r code || exit 1
        script=$(printf %s "$code" | base64 -d) || exit 1
        exec sh -c "$script" sh "$@"
    )
}
wait_for_worker() {
  i=0
  while [ -d /usr/sbin/.mynet-upgrade-lock ] && [ "$i" -lt 100 ]; do /bin/sleep 0.1; i=$((i+1)); done
  cat "/usr/sbin/.mynet-upgrade-$1/worker.log"
  test "$(cat "/usr/sbin/.mynet-upgrade-$1/result")" = "$2"
}
set -- $(run preview dry)
[ "$#" = 10 ] && [ "$7" = 1 ] || exit 1
ident=$1:$2:$3
test ! -d /usr/sbin/.mynet-upgrade-dry
run apply test </bundle
wait_for_worker test verified
test "$(hash /usr/sbin/mynetd)" = "$new"
run inspect test
run rollback test
wait_for_worker test restored
test "$(hash /usr/sbin/mynet)" = "$old"
touch /fail
run apply fail </bundle
wait_for_worker fail restored
test "$(hash /usr/sbin/mynetd)" = "$daemon"
test "$(hash /usr/sbin/mynet)" = "$old"
if run apply truncated </dev/null; then exit 1; fi
chmod 644 "$key.private"
if run apply unsafe </bundle; then exit 1; fi
test "$(hash /usr/sbin/mynet)" = "$old"
echo "router drill passed"
