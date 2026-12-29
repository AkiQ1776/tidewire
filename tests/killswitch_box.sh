#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Real packets against the helper's rules, entirely inside throwaway namespaces (run by test_offline.py):
#   unshare -rnmpf --map-auto --kill-child sh killswitch_box.sh <python> <path to tidewire-helper>
# "this PC" is the outer namespace; "net" is the internet with the VPN server, "box" is a container.
set -e
PY=$1; HELPER=$2
fail() { echo "FAILED: $*"; exit 1; }
[ "$(ip -o link | grep -vc 'link/loopback')" = 0 ] || fail "not isolated"
mount -t tmpfs t /run

ip link set lo up
ip netns add net; ip netns add box
ip link add wan type veth peer name eth0 netns net
ip addr add 192.0.2.2/24 dev wan; ip link set wan up; ip route add default via 192.0.2.1
ip -n net link set lo up; ip -n net link set eth0 up; ip -n net addr add 192.0.2.1/24 dev eth0
ip -n net addr add 1.1.1.1/32 dev lo; ip -n net addr add 203.0.113.5/32 dev lo
ip -n net route add 172.30.0.0/24 via 192.0.2.2
ip link add hostbox type veth peer name eth0 netns box
ip addr add 172.30.0.1/24 dev hostbox; ip link set hostbox up
ip -n box link set eth0 up; ip -n box addr add 172.30.0.2/24 dev eth0; ip -n box route add default via 172.30.0.1
echo 1 > /proc/sys/net/ipv4/ip_forward

cat > /run/serve.py <<'EOF'
import socket, threading
def tcp(port):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", port)); s.listen(50)
    while True: s.accept()[0].close()
for p in (80, 443): threading.Thread(target=tcp, args=(p,), daemon=True).start()
threading.Event().wait()
EOF
ip netns exec net "$PY" -I /run/serve.py &
sleep 0.5
cat > /run/try.py <<'EOF'
import socket, sys
try: socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=1.5).close()
except OSError: sys.exit(1)
EOF
try() { "$PY" -I /run/try.py "$@"; }
user() { setpriv --reuid 1000 --regid 1000 --clear-groups "$PY" -I /run/try.py "$@"; }
box() { ip netns exec box "$PY" -I /run/try.py "$@"; }
helper() { "$PY" -I "$HELPER" "$@"; }

# a real WireGuard tunnel, with no fwmark: its packets have to pass as server traffic
(umask 077; wg genkey > /run/a; wg genkey > /run/b)
ip link add tdw type wireguard
ip -n net link add wg0 type wireguard
wg set tdw private-key /run/a peer "$(wg pubkey < /run/b)" endpoint 192.0.2.1:51820 allowed-ips 10.14.0.0/24
ip netns exec net wg set wg0 private-key /run/b listen-port 51820 peer "$(wg pubkey < /run/a)" allowed-ips 10.14.0.0/24
ip addr add 10.14.0.2/24 dev tdw; ip link set tdw up
ip -n net addr add 10.14.0.1/24 dev wg0; ip -n net link set wg0 up

user 203.0.113.5 80 || fail "the test network doesn't work"
box 203.0.113.5 80 || fail "the test container doesn't reach the internet"

helper apply '{"killswitch": true, "block_ipv6": true, "endpoints": ["192.0.2.1"]}' >/dev/null
try 10.14.0.1 80 || fail "WireGuard can't get through the kill switch"
ping -c 1 -W 2 10.14.0.1 >/dev/null || fail "no ping through the tunnel"
try 203.0.113.5 80 && fail "traffic gets around the tunnel"
try 1.1.1.1 443 && fail "1.1.1.1 is still open"
user 192.0.2.1 80 && fail "an ordinary program reaches the server address"
try 192.0.2.1 80 || fail "the system can't reach the server address"
box 203.0.113.5 80 && fail "a container gets around the kill switch"
box 10.14.0.1 80 || true
echo endpoints-ok

helper admin apply '{"killswitch": true, "endpoints": ["192.0.2.1"], "allow": ["203.0.113.5"]}' >/dev/null
user 203.0.113.5 80 || fail "website bypass doesn't work"
box 203.0.113.5 80 || fail "website bypass doesn't reach containers"
echo allow-ok

# reverse mode with the kill switch: the listed addresses only go through the tunnel
helper admin apply '{"lock": true, "guard": ["203.0.113.5"]}' >/dev/null
user 203.0.113.5 80 && fail "a VPN-only address leaks"
box 203.0.113.5 80 && fail "a VPN-only address leaks from a container"
user 192.0.2.1 80 || fail "reverse mode blocks everything else"
echo guard-ok

helper admin off >/dev/null
user 203.0.113.5 80 || fail "off didn't restore the network"
box 203.0.113.5 80 || fail "off didn't restore the container"
[ -z "$(nft list ruleset)" ] || fail "rules left behind"
echo PASSED
