#!/usr/bin/env bash
set -euo pipefail
umask 077

tree=$(cd "$(dirname "$0")/../.." && pwd)
lab=$(realpath "$1")
port=$2
artifact=$(realpath "$3")
runtime=$(realpath "$4")
controller=$5
mode=${6:-apply}
releases=$(mktemp -d "$lab/releases.XXXXXXXX")

opts=(-o BatchMode=yes -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$lab/known_hosts"
  -o ConnectTimeout=6 -o ServerAliveInterval=5 -o ServerAliveCountMax=2
  -o ControlMaster=auto -o ControlPersist=120 -o "ControlPath=$releases/control"
  -i "$lab/id_ed25519")
target=root@127.0.0.1
remote() { ssh "${opts[@]}" -p "$port" "$target" "$@"; }
fresh_remote() {
  timeout 10s ssh -o ControlMaster=no -o ControlPath=none "${opts[@]}" -p "$port" "$target" "$@"
}
if [[ $(remote hostname) != vps-ops-isolated ]]; then
  printf 'Unexpected guest on loopback\n' >&2
  exit 1
fi

PYTHONPATH="$tree/src" "$controller" "$tree/tests/lab/vm_release.py" "$releases"
remote 'install -d -m 700 /root/vps-ops-lab /etc/vps-ops'
scp "${opts[@]}" -P "$port" "$artifact/panel.tar.gz" "$releases/vps-ops-node.pyz" \
  "$target:/root/vps-ops-lab/"
scp "${opts[@]}" -P "$port" -r "$runtime" "$releases/a" "$releases/b" "$target:/root/vps-ops-lab/"

remote 'bash -se' <<'GUEST'
set -euo pipefail
umask 077
test "$(hostname)" = vps-ops-isolated
cd /root/vps-ops-lab
install -m 755 vps-ops-node.pyz /usr/local/bin/vps-ops-node.pyz
vps-ops-node.pyz install-runtime --runtime runtime
tar -xzf panel.tar.gz -C /usr/local
install -m 644 /usr/local/x-ui/x-ui.service.debian /etc/systemd/system/x-ui.service
mkdir -p /var/log/x-ui
(
  cd /usr/local/x-ui
  ./x-ui setting -listenIP 127.0.0.1 -port 64724 >/dev/null
  ./x-ui setting -getApiToken | tail -n 1 | awk '{print $NF}'
) > panel-token
python3 -c 'import json, pathlib, sqlite3
p=pathlib.Path("/etc/vps-ops/panel.json")
p.write_text(json.dumps({"url":"http://127.0.0.1:64724","token":pathlib.Path("panel-token").read_text().strip()}))
with sqlite3.connect("/etc/x-ui/x-ui.db") as db:
    db.execute("delete from settings where key = ?",("subEnable",))
    db.execute("insert into settings (key,value) values (?,?)",("subEnable","false"))'
rm panel-token
systemctl daemon-reload
systemctl enable --now x-ui
for _ in $(seq 1 30); do
  if ss -H -ltn "sport = :64724" | grep -q .; then break; fi
  sleep 1
done
GUEST
if [[ $mode == check ]]; then
  remote 'bash -se' <<'GUEST'
set -euo pipefail
cd /root/vps-ops-lab
before=$(nft list ruleset)
vps-ops-node.pyz check --bundle a/release
vps-ops-node.pyz check --bundle b/release
python3 -c 'import socket,time
s=socket.socket()
s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(("10.0.2.15",61702))
s.listen()
time.sleep(20)' </dev/null &
occupant=$!
trap 'kill "$occupant" 2>/dev/null || :' EXIT
for _ in $(seq 1 30); do
  if [[ -n $(ss -Hln "sport = :61702") ]]; then break; fi
  sleep 0.1
done
if output=$(vps-ops-node.pyz check --bundle a/release 2>&1); then
  exit 1
fi
case "$output" in
  *"TCP 10.0.2.15:61702 is already listening"*) ;;
  *) printf '%s\n' "$output" >&2; exit 1 ;;
esac
test "$(nft list ruleset)" = "$before"
test ! -e /etc/vps-ops/current
systemctl is-active ssh
systemctl is-active x-ui
echo "Read-only checks passed and detected an occupied endpoint; rules and active release were unchanged."
GUEST
  exit
fi

remote 'cd /root/vps-ops-lab && vps-ops-node.pyz apply --bundle a/release --rollback-seconds 90 && vps-ops-node.pyz status'
remote 'vps-ops-node.pyz confirm'
first=$(remote 'readlink /etc/vps-ops/current')
remote 'vps-ops-node.pyz apply --bundle /root/vps-ops-lab/b/release --rollback-seconds 30'
candidate=$(remote 'readlink /etc/vps-ops/current')
test "$candidate" != "$first"
for _ in $(seq 1 55); do
  if [[ $(remote 'test ! -e /etc/vps-ops/pending.json && readlink /etc/vps-ops/current') == "$first" ]]; then break; fi
  sleep 1
done
test "$(remote 'test ! -e /etc/vps-ops/pending.json && readlink /etc/vps-ops/current')" = "$first"
# shellcheck disable=SC2016
check_services='for unit in ssh x-ui vps-ops-network vps-ops-mihomo vps-ops-caddy; do
  systemctl is-active "$unit" || exit 1
done'
remote "vps-ops-node.pyz status && $check_services"
printf 'Ubuntu 24.04 restored the confirmed release after the independent systemd timer expired.\n'

before=$(remote cat /proc/sys/kernel/random/boot_id)
remote 'systemctl reboot --no-block' || :
timeout 5s ssh "${opts[@]}" -p "$port" -O exit "$target" 2>/dev/null || :
for _ in $(seq 1 90); do
  after=$(fresh_remote cat /proc/sys/kernel/random/boot_id 2>/dev/null || :)
  if [[ -n $after && $after != "$before" ]] &&
    fresh_remote "$check_services && nft list table inet vps_ops >/dev/null" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
test -n "$after" && test "$after" != "$before"
fresh_remote "$check_services && nft list table inet vps_ops >/dev/null"
printf 'Ubuntu 24.04 reloaded the confirmed IPv4 and revocation firewall after reboot.\n'
