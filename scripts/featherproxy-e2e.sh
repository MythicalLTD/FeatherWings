#!/usr/bin/env bash
# End-to-end test of the FeatherProxy integration: two nodes, each a
# Docker-in-Docker container running dockerd and a FeatherProxy agent. Wings
# creates the server containers (through its Docker environment), which must
# come up attached to the private network with FEATHERPROXY_* variables and
# reach each other across nodes by internal name.
#
# Usage: scripts/featherproxy-e2e.sh path/to/featherproxy   (needs Docker, privileged)
set -euo pipefail

FP_BIN=$(readlink -f "${1:?path to the featherproxy binary}")
ROOT=$(cd "$(dirname "$0")/.." && pwd)
DIND=${DIND_IMAGE:-docker:28-dind}
IMG=${TEST_IMAGE:-alpine:3.20}
NET=fpw-e2e-wan
TOKEN=e2e0123456789abcdef0123456789abcdef
UA=aaaaaaaa-0000-0000-0000-000000000001 # proxy, node-a, member
UB=bbbbbbbb-0000-0000-0000-000000000002 # lobby, node-b, member
UE=eeeeeeee-0000-0000-0000-000000000005 # stranger, node-a, no network
PASS=0
FAIL=0
WORK=$(mktemp -d)

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
ok() { printf '  \033[32mPASS\033[0m %s\n' "$*"; PASS=$((PASS + 1)); }
bad() { printf '  \033[31mFAIL\033[0m %s\n' "$*"; FAIL=$((FAIL + 1)); }
check() { local name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
check_not() { local name=$1; shift; if "$@" >/dev/null 2>&1; then bad "$name"; else ok "$name"; fi; }
on() { local n=$1; shift; docker exec "fpw-e2e-$n" "$@"; }
in_ct() { local n=$1 c=$2; shift 2; on "$n" docker exec "$c" "$@"; }
export -f on

cleanup() {
  if [ "${KEEP:-0}" = 1 ]; then return; fi
  for n in a b; do docker rm -f "fpw-e2e-$n" >/dev/null 2>&1 || true; done
  docker network rm "$NET" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT
cleanup
WORK=$(mktemp -d)

log "building the Wings test binary"
(cd "$ROOT" && CGO_ENABLED=0 go test -c -tags featherproxy_e2e -o "$WORK/wings-e2e.test" ./environment/docker)

log "starting two nodes"
docker network create --subnet 172.31.251.0/24 "$NET" >/dev/null
docker image inspect "$IMG" >/dev/null 2>&1 || docker pull -q "$IMG" >/dev/null
CID=$(docker create "$IMG" true)
docker export "$CID" >"$WORK/rootfs.tar"
docker rm "$CID" >/dev/null
declare -A WAN=([a]=172.31.251.11 [b]=172.31.251.12)
for n in a b; do
  docker run -d --privileged --name "fpw-e2e-$n" --hostname "node-$n" \
    --network "$NET" --ip "${WAN[$n]}" -e DOCKER_TLS_CERTDIR= \
    -v "$FP_BIN:/usr/local/bin/featherproxy:ro" -v "$WORK/wings-e2e.test:/usr/local/bin/wings-e2e.test:ro" \
    "$DIND" --storage-driver=vfs >/dev/null
done
declare -A PUB
for n in a b; do
  for _ in $(seq 60); do on "$n" docker info >/dev/null 2>&1 && break; sleep 1; done
  docker exec -i "fpw-e2e-$n" docker import -c 'CMD ["/bin/sh"]' - fp-test:latest <"$WORK/rootfs.tar" >/dev/null
  on "$n" mkdir -p /etc/featherproxy
  docker exec -i "fpw-e2e-$n" sh -c "cat > /etc/featherproxy/config.yml" <<CFG
node_id: node-$n
api:
  host: 0.0.0.0
  port: 8443
  token: $TOKEN
dns:
  upstreams: []
CFG
  PUB[$n]=$(on "$n" featherproxy key)
  on "$n" sh -c 'featherproxy --debug > /var/log/featherproxy.log 2>&1 &'
done
for n in a b; do
  for _ in $(seq 30); do curl -sf "http://${WAN[$n]}:8443/healthz" >/dev/null && break; sleep 1; done
done

log "pushing the topology"
TOPO=$(cat <<JSON
{"revision": 1, "mesh": {"subnet": "100.96.0.0/16"},
 "peers": [
  {"id": "node-a", "public_key": "${PUB[a]}", "endpoint": "${WAN[a]}:51830", "mesh_ip": "100.96.0.1"},
  {"id": "node-b", "public_key": "${PUB[b]}", "endpoint": "${WAN[b]}:51830", "mesh_ip": "100.96.0.2"}],
 "networks": [{"id": "mc", "name": "Minecraft", "subnet": "10.200.0.0/16",
  "slices": {"node-a": "10.200.1.0/24", "node-b": "10.200.2.0/24"},
  "members": [
   {"server_uuid": "$UA", "alias": "proxy", "node_id": "node-a", "ip": "10.200.1.10"},
   {"server_uuid": "$UB", "alias": "lobby", "node_id": "node-b", "ip": "10.200.2.10"}]}]}
JSON
)
for n in a b; do
  curl -sf -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    --data "$TOPO" "http://${WAN[$n]}:8443/api/v1/topology" >/dev/null
done

log "Wings creates the servers"
run_wings() { local n=$1 uuid=$2 ip=$3 gw=$4
  on "$n" env FP_E2E_UUID="$uuid" FP_E2E_IP="$ip" FP_E2E_GATEWAY="$gw" FP_E2E_IMAGE=fp-test:latest \
    wings-e2e.test -test.run TestFeatherProxyE2ECreate -test.v; }
check "node-a: proxy created attached, with FEATHERPROXY_* and internal DNS" run_wings a $UA 10.200.1.10 10.200.1.1
check "node-b: lobby created attached, with FEATHERPROXY_* and internal DNS" run_wings b $UB 10.200.2.10 10.200.2.1
check "node-a: non-member created without private networks" run_wings a $UE "" ""

log "traffic across nodes"
in_ct b $UB sh -c 'nohup sh -c "while :; do echo pong | nc -l -p 25565; done" >/dev/null 2>&1 &'
sleep 1
check "proxy reaches lobby by name (lobby.mc.internal)" bash -c "on a docker exec $UA nc -w 3 lobby.mc.internal 25565 | grep -q pong"
check "proxy reaches lobby by IP" bash -c "on a docker exec $UA nc -w 3 10.200.2.10 25565 | grep -q pong"
check "proxy sees its variables" bash -c "on a docker exec $UA sh -c 'echo \$FEATHERPROXY_HOSTNAME' | grep -q mc.internal"
check_not "non-member cannot reach lobby" bash -c "on a docker exec $UE nc -w 3 10.200.2.10 25565 | grep -q pong"

log "server restart recreates the container and keeps it attached"
on a docker rm -f $UA >/dev/null
check "node-a: proxy recreated attached" run_wings a $UA 10.200.1.10 10.200.1.1
check "recreated proxy reaches lobby" bash -c "on a docker exec $UA nc -w 3 lobby.mc.internal 25565 | grep -q pong"

echo
printf 'passed %d, failed %d\n' "$PASS" "$FAIL"
if [ "$FAIL" -ne 0 ]; then
  for n in a b; do echo "--- node-$n featherproxy log (tail)"; on "$n" tail -n 30 /var/log/featherproxy.log || true; done
  exit 1
fi
