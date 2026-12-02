#!/usr/bin/env bash
set -euo pipefail
umask 077

tree=$(cd "$(dirname "$0")/../.." && pwd)
lab=$(realpath "$1")
admin_port=$2
udp_port=$3
gost=$(realpath "$4")
python=$5
test_dir=$(mktemp -d "$lab/rescue.XXXXXXXX")
pki="$test_dir/pki"
mkdir "$pki"

# The test guest's serial console is the out-of-band channel for its admin host key.
for _ in $(seq 1 60); do
  if grep -q "^ssh-ed25519 " "$lab/serial.log"; then break; fi
  sleep 1
done
awk -v port="$admin_port" '/^ssh-ed25519 / {print "[127.0.0.1]:" port, $1, $2; exit}' \
  "$lab/serial.log" >"$test_dir/admin-known-hosts"
opts=(-o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$test_dir/admin-known-hosts"
  -o ConnectTimeout=5 -o ControlMaster=auto -o ControlPersist=60 -o ControlPath="$test_dir/admin"
  -i "$lab/id_ed25519")
target=root@127.0.0.1
remote() { ssh "${opts[@]}" -p "$admin_port" "$target" "$@"; }
if [[ $(remote hostname) != vps-ops-isolated ]]; then
  printf 'Unexpected guest on loopback\n' >&2
  exit 1
fi

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc -days 2 \
  -subj /CN=VPS-OPS-rescue-lab -addext basicConstraints=critical,CA:TRUE \
  -keyout "$pki/ca.key" -out "$pki/ca.pem" 2>/dev/null
for role in server client; do
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc \
    -subj "/CN=$role" -keyout "$pki/$role.key" -out "$pki/$role.csr" 2>/dev/null
  openssl x509 -req -in "$pki/$role.csr" -CA "$pki/ca.pem" -CAkey "$pki/ca.key" \
    -days 2 -extfile <(printf 'extendedKeyUsage=%sAuth\nsubjectAltName=DNS:rescue.lab.test\n' "$role") \
    -out "$pki/$role.pem" 2>/dev/null
done
ssh-keygen -q -t ed25519 -N '' -f "$test_dir/rescue-login"
ssh-keygen -q -t ed25519 -N '' -f "$test_dir/rescue-host"

cat >"$test_dir/fleet.yaml" <<'YAML'
name: isolation
address: 10.0.2.15
domain: sub.lab.test
ssh_port: 22
ports:
  hy2: [61379, 61380]
  raw: [61702]
  xhttp: [61951]
  subscription: 62247
  xhttp_internal: 62337
reality:
  target: reality.lab.test:443
  sni: reality.lab.test
  public_key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
  short_id: "be1d37e2"
YAML
cat >"$test_dir/rescue.yaml" <<YAML
port: $udp_port
sshd_port: 62949
client_port: 63673
server_name: rescue.lab.test
account: vpsrescue
YAML

PYTHONPATH="$tree/src" "$python" -m vps_ops rescue build \
  --fleet "$test_dir/fleet.yaml" --spec "$test_dir/rescue.yaml" --pki "$pki" \
  --host-key "$test_dir/rescue-host" --authorized-key "$test_dir/rescue-login.pub" \
  --output "$test_dir/package"
remote 'install -d -m 700 /root/rescue-lab'
scp "${opts[@]}" -P "$admin_port" -r "$test_dir/package/server" "$test_dir/package/client" \
  "$test_dir/rescue-login" "$gost" "$target:/root/rescue-lab/"
remote 'bash -se' <<'GUEST'
set -euo pipefail
test "$(hostname)" = vps-ops-isolated
getent passwd vpsrescue >/dev/null || useradd --create-home --shell /bin/bash vpsrescue
cd /root/rescue-lab
install -d -m 755 /etc/vps-ops-rescue
install -m 755 gost /usr/local/bin/gost
install -m 600 server/ca.pem server/server.pem server/server.key server/gost.yaml \
  server/sshd_config server/ssh_host_ed25519_key /etc/vps-ops-rescue/
install -m 644 server/authorized_keys /etc/vps-ops-rescue/
install -m 644 server/*.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable vps-ops-rescue.service
systemctl restart vps-ops-rescue-sshd.service vps-ops-rescue.service
systemctl is-active vps-ops-rescue-sshd.service

# Give the client a real UDP path independent of the guest's management NIC.
client="rescue-$$"
wire="rv$$"
relay=""
cleanup() {
  if [[ -n $relay ]]; then
    kill "$relay" 2>/dev/null || :
    wait "$relay" 2>/dev/null || :
  fi
  ip netns del "$client" 2>/dev/null || :
}
trap cleanup EXIT
ip netns add "$client"
ip link add "$wire" type veth peer name wire netns "$client"
ip addr add 192.0.2.177/30 dev "$wire"
ip link set "$wire" up
ip -n "$client" addr add 192.0.2.178/30 dev wire
ip -n "$client" link set wire up
ip -n "$client" link set lo up
ip -n "$client" route add 10.0.2.15/32 via 192.0.2.177
cd client
test_dir=/root/rescue-lab
ip netns exec "$client" /usr/local/bin/gost -C gost.yaml >"$test_dir/client.log" 2>&1 &
relay=$!
login=(ip netns exec "$client" ssh -n -F ssh_config -o BatchMode=yes -o ConnectTimeout=5 -i "$test_dir/rescue-login")
for _ in $(seq 1 20); do
  if timeout 8s "${login[@]}" rescue-isolation 'id -un' >"$test_dir/login" 2>"$test_dir/login-error"; then break; fi
  sleep 1
done
test "$(cat "$test_dir/login")" = vpsrescue
echo "New rescue SSH login succeeded over authenticated QUIC"

# The rescue can authenticate even while the business plane is absent.
timeout 8s "${login[@]}" rescue-isolation \
  '! systemctl is-active --quiet vps-ops-mihomo vps-ops-caddy x-ui'
systemctl is-active ssh

# Check that an SSH host-key mismatch is enforced inside the successful TLS path.
mv known_hosts known_hosts.good
awk '{print "rescue-isolation", $1, $2}' "$test_dir/server/authorized_keys" >known_hosts
if timeout 8s "${login[@]}" rescue-isolation 'id -un' 2>"$test_dir/wrong-host-key"; then
  exit 1
fi
grep -Eqi 'host key verification failed|host identification has changed' "$test_dir/wrong-host-key"
mv known_hosts.good known_hosts

# Repeat the QUIC exchange without a client certificate.
kill "$relay"
wait "$relay" || :
relay=""
sed '/^[[:space:]]*certFile:/d; /^[[:space:]]*keyFile:/d' gost.yaml >unauthenticated.yaml
ip netns exec "$client" /usr/local/bin/gost -C unauthenticated.yaml >"$test_dir/unauthenticated.log" 2>&1 &
relay=$!
sleep 0.7
if timeout 8s "${login[@]}" rescue-isolation 'id -un' 2>"$test_dir/no-client-cert"; then
  exit 1
fi
journalctl "_SYSTEMD_INVOCATION_ID=$(systemctl show -p InvocationID --value vps-ops-rescue)" --no-pager |
  grep -qi "client didn't provide a certificate"
echo "Missing TLS client certificate and incorrect pinned SSH host key rejected"
printf 'Rescue lab logs at %s\n' "$test_dir"
GUEST
