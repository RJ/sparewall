#!/bin/bash
# Two-NIC nodes behind plain switches, with no VLANs at all (#177): the WAN
# on one port, and on the other one segment that is the LAN, the
# management network and, in a pair, the sync network. The nodes have no
# other NIC: they are managed over the LAN, from sw-tadmin, as a site's
# admin would.
#
#   1. A standalone node: management, DHCP and forwarding on the LAN NIC;
#      management.sources admits the admin's SSH and refuses another LAN
#      host's, which may still ping the node; a site-to-site tunnel to a
#      branch on the WAN (#148); IPv6 on the WAN by DHCPv6, with a
#      delegated prefix (#213), a /64 of which the LAN takes, with SLAAC
#      and DNS from the node's RAs, until the ISP delegates another
#      (#214).
#   2. A pair: pairing with the sync tunnel over the LAN, Kea's lease and
#      conntrack replication over it, and a failover that a connection
#      through the pair survives, after which the client renews its lease
#      from the new master.
#
#   tests/vm/two-nic-test.sh WORKDIR
#       (WORKDIR/output/qcow2/disk.qcow2 from build-disk.sh)
set -euo pipefail
WORK=${1:?usage: two-nic-test.sh WORKDIR}
HERE=$(cd "$(dirname "$0")" && pwd)
cd "$WORK"

log() { printf '\n=== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
ns() { local n=$1; shift; sudo ip netns exec "sw-$n" "$@"; }
# Ubuntu 26.04's AppArmor profile for wg lets it read keys and
# configurations only under /etc/wireguard (#370): a root-owned copy
# there, by the file's name, for wg to read.
# One directory per run, which cleanup removes.
WG_DIR=/etc/wireguard/sparewall-test-$$
wg_file() {
    sudo install -d -m 700 "$WG_DIR" &&
        sudo install -m 600 -o root -g root "$1" "$WG_DIR/$(basename "$1")" &&
        echo "$WG_DIR/$(basename "$1")"
}
wait_for() { # seconds description command...
    local deadline=$((SECONDS + $1)) what=$2
    shift 2
    until "$@" >/dev/null 2>&1; do
        [ $SECONDS -lt $deadline ] || fail "timed out waiting for $what"
        sleep 3
    done
}

#        name  wan MAC            lan MAC            wan tap  lan tap  LAN address
FW1=(fw1 52:54:00:21:00:01 52:54:00:21:00:02 tnwan1 tnlan1 192.168.1.2)
FW2=(fw2 52:54:00:22:00:01 52:54:00:22:00:02 tnwan2 tnlan2 192.168.1.3)
ADMIN_MAC=52:54:00:12:34:10
LEASES=/var/lib/containers/storage/volumes/sparewall-kea-leases/_data/kea-leases4.csv

addr_of() { case $1 in fw1) echo "${FW1[5]}" ;; fw2) echo "${FW2[5]}" ;; esac; }

# Everything the admin does goes over the LAN, from sw-tadmin.
at() { # node command...
    local a; a=$(addr_of "$1"); shift
    timeout "${AT_TIMEOUT:-90}" sudo ip netns exec sw-tadmin \
        ssh -i "$WORK/id_ed25519" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o ConnectTimeout=5 -o LogLevel=ERROR -o ServerAliveInterval=5 -o ServerAliveCountMax=3 \
        "admin@$a" "$@"
}
status() { at "$1" 'sudo sparewall status -o json'; }
role() { status "$1" | jq -r .role; }
in_sync() { status "$1" | jq -e '.sync.state == "in-sync"'; }
is_master() { [ "$(role "$1")" = MASTER ]; }
healthy() { [ "$(status "$1" | jq -r .health.level)" = ok ]; }

cleanup() {
    local rc=$?
    sudo rm -rf "${WG_DIR:-/nonexistent}"
    if [ $rc -ne 0 ]; then
        for f in flow.log; do [ -f "$f" ] && { echo "--- $f"; tail -5 "$f"; }; done
        for n in fw1 fw2; do
            [ -f "$n.pid" ] || continue
            echo "--- $n"
            at "$n" 'sudo journalctl -b -u sparewalld --no-pager | tail -40
                timeout 20 sudo sparewall status; ip -br addr; ip -d link show type vlan
                sudo nft list chain inet sparewall input; sudo wg show swsync 2>&1' 2>/dev/null \
                || sudo tail -40 "$n.serial" || true
        done
    fi
    [ $rc -eq 0 ] || [ -z "${V6_DUMP:-}" ] || v6_dump
    sudo pkill -f "$HERE/echo.py" 2>/dev/null || true
    isp6_stop
    stop_vm fw1
    stop_vm fw2
}
trap cleanup EXIT

# The ISP's IPv6 (#213): radvd and Kea's DHCPv6 server in sw-tisp.
# shellcheck source=isp6.sh
. "$HERE/isp6.sh"
# shellcheck source=wan-probe.sh
. "$HERE/wan-probe.sh"
v6_dump() {
    set +e
    isp6_dump tisp
    echo "--- tclient"; ns tclient ip -6 addr show dev eth0; ns tclient ip -6 route
    ns tclient timeout 10 rdisc6 -1 eth0
    echo "--- fw1"
    at fw1 'ip -6 addr; ip -6 route; networkctl status wan0 lan0 --no-pager -n 0
        sudo journalctl -b -u systemd-networkd --no-pager | grep -iE "dhcp6|ndisc|ipv6|pd|prefix" | tail -40
        sudo journalctl -b -u sparewalld --no-pager | grep -iE "withdrawn|prefix" | tail -10
        sudo head -50 /run/systemd/network/*.network.d/60-sparewall-withdrawn.conf 2>/dev/null
        sudo nft list chain inet sparewall input; sudo nft list chain inet sparewall forward
        sysctl net.ipv6.conf.all.forwarding net.ipv6.conf.lan0.forwarding net.ipv6.conf.wan0.forwarding'
    # What sparewalld reads for its ipv6 status (#216): networkd's IPv6
    # routes and nexthops, on wan0 and the manager's own.
    echo "--- networkd describe (IPv6 routes, nexthops)"
    at fw1 'networkctl --json=short status' | jq -c '
        {manager_routes: [.Routes[]? | select(.Family == 10 and .DestinationPrefixLength == 0)],
         wan0: [.Interfaces[] | select(.Name == "wan0")
                | {routes: [.Routes[]? | select(.Family == 10 and .DestinationPrefixLength == 0)],
                   nexthops: .NextHops, dhcp6: .DHCPv6Client.Prefixes}]}'
    echo "--- sparewall status ipv6"; status fw1 | jq -c .ipv6
    set -e
} 2>&1

stop_vm() { # node
    [ -f "$1.pid" ] || return 0
    sudo kill "$(sudo cat "$1.pid")" 2>/dev/null || true
    rm -f "$1.pid"
    sleep 2
}

# A VM with exactly two NICs, the WAN's and the LAN's, and its identity:
# the LAN NIC is the management NIC.
boot() { # name wan-mac lan-mac wan-tap lan-tap address
    cp output/qcow2/disk.qcow2 "$1.qcow2"
    cat > "$1.json" <<JSON
{"node": "$1", "ssh_keys": ["$(cat id_ed25519.pub)"], "management": {"nic": "$3", "address": "$6/24"}}
JSON
    sudo qemu-system-x86_64 -machine q35,accel=kvm -cpu host -m 1536 -smp 2 \
        -drive "file=$1.qcow2,if=virtio,format=qcow2" \
        -netdev "tap,id=n0,ifname=$4,script=no,downscript=no" \
        -device "virtio-net-pci,netdev=n0,mac=$2" \
        -netdev "tap,id=n1,ifname=$5,script=no,downscript=no" \
        -device "virtio-net-pci,netdev=n1,mac=$3" \
        -smbios "type=11,value=io.systemd.credential.binary:sparewall.identity=$(base64 -w0 "$1.json")" \
        -display none -serial "file:$1.serial" -pidfile "$1.pid" -daemonize
}

# A host on a bridge, in a namespace of its own.
host() { # name bridge mac [address/len]
    sudo ip netns add "sw-$1"
    sudo ip link add "v-$1" type veth peer name eth0 netns "sw-$1"
    sudo ip link set "v-$1" master "$2" up
    ns "$1" ip link set lo up
    ns "$1" ip link set eth0 address "$3" up
    [ -z "${4:-}" ] || ns "$1" ip addr add "$4" dev eth0
}

cat > "$WORK/udhcpc.sh" <<'SH'
#!/bin/sh
case "$1" in
bound|renew)
    ip -4 addr flush dev "$interface"   # only IPv4: IPv6 SLAAC needs the link-local address
    ip addr add "$ip/${mask:-24}" dev "$interface"
    [ -n "$router" ] && ip route replace default via "${router%% *}"
    ;;
esac
SH
chmod +x "$WORK/udhcpc.sh"
lease() { # namespace
    ns "$1" busybox udhcpc -i eth0 -n -q -t 10 -T 3 -s "$WORK/udhcpc.sh" >/dev/null 2>&1 \
        || fail "no DHCP lease on $1"
    ns "$1" ip -4 -br addr show dev eth0 | awk '{print $3}' | cut -d/ -f1
}

log "two plain switches, no VLANs"
for b in tnwan tnlan; do
    sudo ip link add "$b" type bridge
    sudo ip link set "$b" up
done
for t in "${FW1[3]}" "${FW2[3]}"; do sudo ip tuntap add "$t" mode tap; sudo ip link set "$t" master tnwan up; done
for t in "${FW1[4]}" "${FW2[4]}"; do sudo ip tuntap add "$t" mode tap; sudo ip link set "$t" master tnlan up; done
# The ISP's gateway (203.0.113.6), with an outside address behind it: an
# echo server, and one that answers with the address a connection came
# from.
host tisp tnwan 02:00:00:00:21:06 203.0.113.6/29
ns tisp ip addr add 198.18.0.1/32 dev lo
ns tisp python3 "$HERE/echo.py" server &
ns tisp python3 "$HERE/echo.py" whoami &
# On the LAN: the admin (by its reservation's address), another host,
# and a DHCP client.
host tadmin tnlan "$ADMIN_MAC" 192.168.1.10/24
host tother tnlan 02:00:00:00:21:20 192.168.1.20/24
host tclient tnlan 02:00:00:00:21:30
[ -f id_ed25519 ] || ssh-keygen -q -t ed25519 -N '' -f id_ed25519
sleep 1

# --- 1. standalone -----------------------------------------------------------
log "a standalone two-NIC node, managed over its LAN port"
boot "${FW1[@]}"
wait_for 900 "fw1 SSH over the LAN" at fw1 true
cat > site.yaml <<EOF
schema: 1
cluster:
  nodes: [fw1]
management:
  network: lan
  sources: [192.168.1.10]
ports:
  fw1:
    wan0: { nic: "${FW1[1]}" }
    lan0: { nic: "${FW1[2]}" }
networks:
  wan:
    port: wan0
    role: wan
    addresses: { fw1: 203.0.113.2/29 }
    gateway: 203.0.113.6
  lan:
    port: lan0
    role: management
    addresses: { fw1: 192.168.1.2/24 }
zones:
  wan: { networks: [wan] }
  lan: { networks: [lan] }
policy:
  lan->wan: { action: accept, nat: masquerade }
  lan->self:
    action: drop
    rules:
      ping: { order: 100, proto: icmp, icmp_type: [echo-request], action: accept }
      dns: { order: 200, proto: udp, dport: 53, action: accept }
  wan->self: { action: drop }
dhcp:
  lan:
    pool: 192.168.1.100-192.168.1.199
    reservations:
      admin: { mac: "$ADMIN_MAC", address: 192.168.1.10, hostname: admin }
EOF
at fw1 'cat > /tmp/site.yaml' < site.yaml
# The management port is renamed (mgmt0 -> lan0), which may cut this
# session.
at fw1 'sudo sparewall apply -f /tmp/site.yaml --confirm 0' || true
sleep 5
wait_for 120 "fw1 SSH after the first apply" at fw1 true
wait_for 300 "fw1 healthy" healthy fw1
[ -z "$(at fw1 'ip -d -br link show type vlan')" ] || fail "fw1 has VLAN devices: $(at fw1 'ip -d -br link show type vlan')"

log "DHCP and forwarding on the LAN NIC"
c=$(lease tclient)
case $c in 192.168.1.1[0-9][0-9]) ;; *) fail "the client's lease $c is not from the pool" ;; esac
seen=$(ns tclient python3 "$HERE/echo.py" ask 198.18.0.1 7002) || fail "the client cannot reach the outside"
[ "$seen" = 203.0.113.2 ] || fail "the client reached the outside as $seen, not 203.0.113.2"
# What the node sees, by network (#263): the client among the LAN's
# neighbours, and the default route on the WAN.
at fw1 'sudo sparewall neighbours lan -o json' \
    | jq -e --arg c "$c" 'any(.[]; .address == $c and .network == "lan" and .iface == "lan0")' >/dev/null \
    || fail "sparewall neighbours lan does not list the client $c: $(at fw1 'sudo sparewall neighbours lan')"
at fw1 'sudo sparewall routes wan -4 -o json' \
    | jq -e 'any(.[]; .destination == "default" and .network == "wan")' >/dev/null \
    || fail "sparewall routes wan has no default route: $(at fw1 'sudo sparewall routes wan -4')"
if at fw1 'sudo sparewall neighbours nosuchnet' >/dev/null 2>&1; then
    fail "sparewall neighbours took a network the document does not have"
fi
# Tools from the node (#264): ping and traceroute to the admin from the
# node's own LAN address; a host that is no host is refused.
at fw1 'sudo sparewall ping 192.168.1.10 --from lan -n 2' > tool.txt 2>&1 \
    || fail "sparewall ping from lan failed: $(cat tool.txt)"
grep -q '2 received' tool.txt || fail "sparewall ping got no replies: $(cat tool.txt)"
grep -q ') from 192\.168\.1\.2 :' tool.txt \
    || fail "sparewall ping --from lan did not leave from the node's LAN address 192.168.1.2: $(cat tool.txt)"
at fw1 'sudo sparewall traceroute 192.168.1.10 --from lan' > tool.txt 2>&1 \
    || fail "sparewall traceroute failed: $(cat tool.txt)"
grep -q '192\.168\.1\.10' tool.txt || fail "sparewall traceroute did not reach the admin: $(cat tool.txt)"
if at fw1 "sudo sparewall ping 'x;reboot'" >/dev/null 2>&1; then
    fail "sparewall ping took a host that is no host"
fi

log "management.sources: the admin's SSH only; the rest of the LAN still pings the node"
ns tother ping -c 2 -W 2 192.168.1.2 >/dev/null || fail "another LAN host cannot ping the node (lan->self allows it)"
if ns tother timeout 5 bash -c 'exec 3<>/dev/tcp/192.168.1.2/22' 2>/dev/null; then
    fail "another LAN host reached the node's SSH"
fi
if ns tother timeout 5 bash -c 'exec 3<>/dev/tcp/192.168.1.2/443' 2>/dev/null; then
    fail "another LAN host reached the node's HTTPS"
fi
ns tadmin timeout 5 bash -c 'exec 3<>/dev/tcp/192.168.1.2/443' \
    || fail "the admin cannot reach the node's HTTPS"
# Over IPv6 with no network on it (#246): with no sources, as before
# IPv6, the admin reaches SSH by link-local address; an IPv6 source then
# matches nothing, though IPv6 is dropped here only after this rule.
tcp6() { # namespace, address[%eth0], port[, source]: a connection there over IPv6
    ns "$1" timeout 6 python3 -c '
import socket, sys
src = (sys.argv[3], 0) if len(sys.argv) > 3 else None
socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=5, source_address=src)' "${@:2}" 2>/dev/null
}
lladdr() { ns "$1" ip -6 -br addr show dev eth0 scope link | grep -o 'fe80::[0-9a-f:]*' | head -1; }
admin_ll=$(lladdr tadmin)
node_ll=$(at fw1 'ip -6 -br addr show dev lan0 scope link' | grep -o 'fe80::[0-9a-f:]*' | head -1)
[ -n "$admin_ll" ] && [ -n "$node_ll" ] || fail "no link-local addresses on the LAN ($admin_ll, $node_ll)"
jq -n '{management: {sources: null}}' | at fw1 'cat > /tmp/ll.json'
at fw1 'sudo sparewall merge -f /tmp/ll.json --confirm 0' >/dev/null
wait_for 30 "the admin's SSH by link-local address, with no sources" tcp6 tadmin "$node_ll%eth0" 22
jq -n --arg a "$admin_ll" '{management: {sources: ["192.168.1.10", $a]}}' | at fw1 'cat > /tmp/ll.json'
at fw1 'sudo sparewall merge -f /tmp/ll.json --confirm 0' >/dev/null
if tcp6 tadmin "$node_ll%eth0" 22; then
    fail "the admin reached SSH over IPv6 ($admin_ll) with no IPv6 on the management network"
fi
jq -n '{management: {sources: ["192.168.1.10"]}}' | at fw1 'cat > /tmp/ll.json'
at fw1 'sudo sparewall merge -f /tmp/ll.json --confirm 0' >/dev/null

log "a site-to-site tunnel to a branch (#148)"
# tsite, beside the ISP, is a branch office: fw1 routes its network,
# 10.20.0.0/24, through the tunnel and starts the tunnel itself; the
# branch is configured from what fw1 prints for it, without a keepalive,
# so it never sends first.
wg genkey > site.key
wg pubkey < site.key > site.pub
host tsite tnwan 02:00:00:00:21:07 203.0.113.5/29
ns tsite ip link add lan0 type dummy
ns tsite ip addr add 10.20.0.1/24 dev lan0
ns tsite ip link set lan0 up
jq -n --arg k "$(cat site.pub)" '{
    vpn: {branch: {listen_port: 51821, endpoint: "203.0.113.2", addresses: ["10.98.0.1/30"], zone: "branch",
        peers: {tsite: {public_key: $k, endpoint: "203.0.113.5:51821",
            addresses: ["10.98.0.2/32", "10.20.0.0/24"], keepalive: 10}}}},
    zones: {branch: {}},
    policy: {"lan->branch": {action: "accept"}, "branch->lan": {action: "accept"}}
}' | at fw1 'cat > /tmp/site-vpn.json'
at fw1 'sudo sparewall merge -f /tmp/site-vpn.json --confirm 0' >/dev/null
at fw1 'sudo sparewall vpn peer-config tsite' > tsite.conf
grep -qx 'Endpoint = 203.0.113.2:51821' tsite.conf || fail "the branch's config does not name fw1: $(cat tsite.conf)"
grep -qx 'AllowedIPs = 10.98.0.0/30, 192.168.1.0/24' tsite.conf \
    || fail "the branch's config does not route fw1's tunnel and LAN: $(grep AllowedIPs tsite.conf)"
(umask 077; sed -e "s|^PrivateKey = .*|PrivateKey = $(cat site.key)|" \
    -e '/^PersistentKeepalive/d' -e '/^Address/d' tsite.conf > tsite-wg.conf)
ns tsite ip link add wg0 type wireguard
ns tsite wg setconf wg0 "$(wg_file "$PWD/tsite-wg.conf")"
ns tsite ip addr add "$(sed -n 's/^Address = //p' tsite.conf)" dev wg0
ns tsite ip link set wg0 up
for n in 10.98.0.0/30 192.168.1.0/24; do ns tsite ip route add "$n" dev wg0; done
site_session() { [ "$(ns tsite wg show wg0 latest-handshakes | awk '{print $2}')" -gt 0 ]; }
wait_for 60 "fw1 starts the branch's tunnel" site_session
at fw1 'ip route show 10.20.0.0/24' | grep -q 'dev branch' || fail "fw1 does not route the branch's network through the tunnel"
# Both ways, without NAT between the sites.
ns tclient ping -c 2 -W 2 10.20.0.1 >/dev/null || fail "the LAN cannot reach the branch's network"
ns tsite ping -c 2 -W 2 -I 10.20.0.1 "$c" >/dev/null || fail "the branch's network cannot reach the LAN"
ns tsite python3 "$HERE/echo.py" whoami &
sleep 1
seen=$(ns tclient python3 "$HERE/echo.py" ask 10.20.0.1 7002) || fail "the LAN cannot connect to the branch"
[ "$seen" = "$c" ] || fail "the branch saw the LAN's connection from $seen, not $c"
wait_for 60 "fw1 healthy with the tunnel up" healthy fw1

log "a WireGuard client: the LAN's traffic leaves through a provider (#149)"
# tprov, beside the ISP, is a VPN provider: it gives fw1 10.64.0.2 and
# masquerades what comes through the tunnel out of its own address,
# 203.0.113.4, which is what the outside then sees. It stays for the pair.
wg genkey > prov.key
wg pubkey < prov.key > prov.pub
wg genkey > egress.key
wg pubkey < egress.key > egress.pub
host tprov tnwan 02:00:00:00:21:04 203.0.113.4/29
ns tprov ip route add default via 203.0.113.6
ns tprov sysctl -qw net.ipv4.ip_forward=1
ns tprov iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE
ns tprov ip link add wg0 type wireguard
ns tprov wg set wg0 listen-port 51820 private-key "$(wg_file "$PWD/prov.key")" \
    peer "$(cat egress.pub)" allowed-ips 10.64.0.2/32
ns tprov ip addr add 10.64.0.1/24 dev wg0
ns tprov ip link set wg0 up
# The client's document, for this node and the pair.
client_doc() {
    jq -n --arg k "$(cat prov.pub)" '{
        zones: {egress: {}},
        vpn_clients: {egress: {private_key: "secret:egress-key", addresses: ["10.64.0.2/32"],
            zone: "egress", peer: {public_key: $k, endpoint: "203.0.113.4:51820"},
            route: {networks: ["lan"]}}},
        policy: {"lan->egress": {action: "accept"}}
    }'
}
at fw1 'sudo sparewall secret set egress-key' < egress.key
client_doc | at fw1 'cat > /tmp/client.json'
at fw1 'sudo sparewall merge -f /tmp/client.json --confirm 0' >/dev/null
prov_session() { [ "$(ns tprov wg show wg0 latest-handshakes | awk '{print $2}')" -gt 0 ]; }
wait_for 60 "fw1 connects to the provider" prov_session
via_provider() { [ "$(ns tclient python3 "$HERE/echo.py" ask 198.18.0.1 7002)" = 203.0.113.4 ]; }
wait_for 30 "the LAN reaches the outside through the provider" via_provider
# fw1's own traffic keeps the WAN, and the branch keeps its tunnel.
at fw1 'ip route get 198.18.0.1' | grep -q 'dev wan' || fail "fw1's own traffic does not leave by the WAN: $(at fw1 'ip route get 198.18.0.1')"
ns tclient ping -c 2 -W 2 10.20.0.1 >/dev/null || fail "the LAN lost the branch to the provider's tunnel"
# The kill switch: without the tunnel the LAN's traffic goes nowhere,
# not out of the WAN; networkd brings it back.
at fw1 'sudo ip link del egress'
if seen=$(ns tclient python3 "$HERE/echo.py" ask 198.18.0.1 7002 2>/dev/null); then
    fail "with the tunnel gone the LAN reached the outside as $seen"
fi
at fw1 'sudo nft list chain inet sparewall forward' | grep 'vpn-client-egress:kill-switch' | grep -qv 'packets 0 ' \
    || fail "the kill switch did not drop the LAN's traffic"
at fw1 'sudo networkctl reload'
wait_for 60 "the LAN through the provider again" via_provider
wait_for 120 "fw1 healthy with the client" healthy fw1

log "a WireGuard client with destinations: only what they name leaves there (#149)"
# The existing wildcard listener answers on both outside addresses.
ns tisp ip addr add 198.18.0.2/32 dev lo
jq -n '{objects: {chosen: {type: "ipv4", elements: ["198.18.0.1"]}},
        vpn_clients: {egress: {route: {destinations: ["@chosen"]}}}}' | at fw1 'cat > /tmp/dst.json'
at fw1 'sudo sparewall merge -f /tmp/dst.json --confirm 0' >/dev/null
at fw1 'sudo nft list chain inet sparewall vpn_client_mark' | grep 'vpn-client-egress:mark' | grep -q '@chosen' \
    || fail "the destinations did not render a marking rule: $(at fw1 'sudo nft list chain inet sparewall vpn_client_mark')"
# ip rule puts the interface between the mark and the table, so the two
# are matched apart: fwmark 0x1/0x1 iif lan0 lookup 5360.
at fw1 'ip rule show' | grep -Eq 'from all fwmark 0x1/0x1.*lookup 5360' \
    || fail "no rule sends the marked traffic to the client's table: $(at fw1 'ip rule show')"
# One destination, and everything else: the same listener host, opposite
# paths, decided only by the object.
via_wan() { [ "$(ns tclient python3 "$HERE/echo.py" ask 198.18.0.2 7002)" = 203.0.113.2 ]; }
wait_for 45 "the destination out through the provider" via_provider
wait_for 45 "what the destinations do not name out by the WAN" via_wan
# With the tunnel gone, the destinations' traffic is held from every other
# way out, while the rest of the LAN's traffic keeps using the WAN: the
# kill switch now holds what matched, not the whole network.
at fw1 'sudo ip link del egress'
sleep 2
if seen=$(ns tclient python3 "$HERE/echo.py" ask 198.18.0.1 7002 2>/dev/null); then
    fail "with the tunnel gone the LAN reached the destination as $seen"
fi
at fw1 'sudo nft list chain inet sparewall forward' | grep 'vpn-client-egress:hold' | grep -qv 'packets 0 ' \
    || fail "the hold did not drop the marked traffic: $(at fw1 'sudo nft list chain inet sparewall forward')"
via_wan || fail "the destinations took the WAN path with them while the tunnel was down"
at fw1 'sudo networkctl reload'
wait_for 60 "the destination through the provider again" via_provider
via_wan || fail "the WAN path was lost when the tunnel came back"
wait_for 120 "fw1 healthy with the destinations" healthy fw1
# Restore the original whole-network route for the remaining tests.
ns tisp ip addr del 198.18.0.2/32 dev lo
jq -n '{objects: {chosen: null}, vpn_clients: {egress: {route: {destinations: null}}}}' | at fw1 'cat > /tmp/nodst.json'
at fw1 'sudo sparewall merge -f /tmp/nodst.json --confirm 0' >/dev/null
at fw1 'sudo networkctl reload'
wait_for 60 "the LAN through the provider again" via_provider
wait_for 120 "fw1 healthy with the client" healthy fw1
ns tprov wg set wg0 peer "$(cat egress.pub)" remove
ns tprov wg set wg0 peer "$(cat egress.pub)" allowed-ips 10.64.0.2/32

log "IPv6 on the WAN: an address by DHCPv6, a delegated prefix, routes from RAs (#213)"
# tisp is also the ISP's IPv6 router. Its advertisements set the M and O
# flags and carry no prefix, so the WAN's address comes from DHCPv6 only;
# Kea gives it one from 2001:db8:ffff::/64 and delegates /56s out of
# 2001:db8:100::/48.
isp6_start tisp
kea6_start tisp 2001:db8:100::
jq -n '{networks: {wan: {ipv6: {mode: "dhcpv6"}}},
        objects: {wan6: {type: "ipv6", dynamic: {network: "wan"}}}}' | at fw1 'cat > /tmp/v6.json'
at fw1 'sudo sparewall merge -f /tmp/v6.json --confirm 0' >/dev/null
wan6() { at fw1 'ip -6 -br addr show dev wan0 scope global' | grep -o '2001:db8:ffff::1[0-9a-f][0-9a-f]'; }
V6_DUMP=1
wait_for 120 "fw1's WAN address by DHCPv6" wan6
a=$(wan6 | head -1)
at fw1 'ip -6 route show default dev wan0' | grep -q 'via fe80::' \
    || fail "no IPv6 default route from the RAs: $(at fw1 'ip -6 route show default')"
# A /56 delegated to fw1, whose DUID is its WAN MAC (DUID-LL), so a
# reboot asks for the same lease and prefix. Kea's lease file:
# address,duid,valid_lifetime,expire,subnet_id,pref_lifetime,lease_type,iaid,prefix_len,...
duid="00:03:00:01:${FW1[1]}"
pd() { sudo awk -F, -v d="$duid" '$7 == 2 && $9 == 56 && $2 == d' "$KEA6_LEASES" | grep -q .; }
wait_for 60 "a /56 delegated to fw1's DUID $duid" pd
sudo awk -F, -v d="$duid" '$7 == 0 && $2 == d {print $1}' "$KEA6_LEASES" | grep -qx "$a" \
    || fail "fw1's address $a is not its DHCPv6 lease"
at fw1 'ping -6 -c 2 -W 2 2001:db8:ffff::1' >/dev/null || fail "fw1 cannot reach the ISP over IPv6"
at fw1 'sudo nft list set inet sparewall wan6' | grep -q "$a" \
    || fail "the wan6 object does not hold the WAN's address: $(at fw1 'sudo nft list set inet sparewall wan6')"
# The WAN zone reaches nothing on the node over IPv6 either (wan->self).
if ns tisp timeout 5 bash -c "exec 3<>/dev/tcp/$a/22" 2>/dev/null; then
    fail "the ISP reached fw1's SSH over IPv6"
fi
wait_for 60 "fw1 healthy with IPv6 on the WAN" healthy fw1
# Status shows the WAN's IPv6 as networkd has it (#216), and health's
# ipv6 check is satisfied.
status fw1 > st.json
jq -e --arg a "$a/128" '.ipv6.wan.addresses | map(.address) | index($a)' st.json >/dev/null \
    || fail "status shows no WAN address $a: $(jq -c .ipv6 st.json)"
jq -e '.ipv6.wan.delegated[0] | .address == "2001:db8:100::/56" and .valid_seconds > 0' st.json >/dev/null \
    || fail "status shows no delegated prefix: $(jq -c .ipv6 st.json)"
jq -e '.ipv6.wan.default_gateway | startswith("fe80::")' st.json >/dev/null \
    || fail "status shows no IPv6 default route: $(jq -c .ipv6 st.json)"
jq -e '.health.checks[] | select(.name == "ipv6") | .level == "ok"' st.json >/dev/null \
    || fail "no ipv6 health check, or not ok: $(jq -c .health st.json)"

log "IPv6 inside: the LAN takes a /64 of the delegated prefix; SLAAC and DNS from the RAs (#214)"
# The ISP routes what it delegates to fw1.
ns tisp ip -6 route add 2001:db8:100::/48 via "$a" dev eth0
# Without the provider's tunnel from #149 now: it carries IPv4 only, and
# its kill switch keeps the LAN's IPv6 from the WAN too, so none would
# leave around it (validation warns of exactly that).
jq -n '{vpn_clients: {egress: null}, zones: {egress: null}, policy: {"lan->egress": null}}' \
    | at fw1 'cat > /tmp/noclient.json'
at fw1 'sudo sparewall merge -f /tmp/noclient.json --confirm 0' >/dev/null
jq -n '{networks: {lan: {ipv6: {mode: "delegated", subnet_id: 1}}},
        dns: {enabled: true, domain: "home.arpa", records: {nas: "192.168.1.50"}}}' \
    | at fw1 'cat > /tmp/v6in.json'
at fw1 'sudo sparewall merge -f /tmp/v6in.json --confirm 0' >/dev/null
lan_prefix() { # fw1's current /64 on the LAN, as 2001:db8:...:1:: (it is ::1 there)
    at fw1 'ip -6 addr show dev lan0 scope global -deprecated' \
        | grep -o 'inet6 2001:db8:[0-9a-f:]*::1/64' | sed 's/^inet6 //; s|1/64$||' | head -1
}
wait_for 90 "a /64 of the delegated prefix on fw1's LAN" lan_prefix
p1=$(lan_prefix)
case $p1 in 2001:db8:100:1::) ;; *) fail "the LAN's prefix is $p1, not subnet 1 of 2001:db8:100::/56" ;; esac
client6() { # the client's SLAAC address in prefix $1 (2001:db8:...:1::)
    # A SLAAC address fills all 64 bits after the prefix, so it has no
    # "::": match on the prefix's four groups. A tentative address (DAD
    # not done) cannot be a source yet.
    ns tclient ip -6 -br addr show dev eth0 scope global -tentative | grep -o "${1%::}:[0-9a-f:]*" | head -1 | grep .
}
wait_for 60 "the client's SLAAC address in $p1/64" client6 "$p1"
c6=$(client6 "$p1")
ll=$(at fw1 'ip -6 -br addr show dev lan0 scope link' | grep -o 'fe80::[0-9a-f:]*')
ns tclient rdisc6 -1 eth0 > ra.txt 2>&1 || true
grep -q "Recursive DNS server *: *$ll" ra.txt || fail "the RA names no DNS server $ll: $(cat ra.txt)"
grep -q "DNS search list *: *home.arpa" ra.txt || fail "the RA names no search domain: $(cat ra.txt)"
seen=$(ns tclient dig +short +time=3 +tries=2 "@$ll%eth0" nas.home.arpa A)
[ "$seen" = 192.168.1.50 ] || fail "the node's resolver over IPv6 answered '$seen' for nas.home.arpa"
at fw1 'sudo sparewall lookup nas.home.arpa A --server 192.168.1.2' | grep -q '192\.168\.1\.50' \
    || fail "sparewall lookup does not find nas.home.arpa (#264)"
ns tclient ping -6 -c 2 -W 2 2001:db8:ffff::1 >/dev/null || fail "the client cannot reach the ISP over IPv6"
lan_status_prefix() { [ "$(status fw1 | jq -c .ipv6.lan.prefixes)" = "[\"$1/64\"]" ]; }
lan_status_prefix "$p1" || fail "status does not show the LAN advertising $p1/64: $(status fw1 | jq -c .ipv6.lan)"
# Nothing from the WAN reaches the client unasked (no wan->lan policy).
if ns tisp ping -6 -c 2 -W 2 "$c6" >/dev/null 2>&1; then
    fail "the ISP reached the client $c6 unasked"
fi

log "nothing the node serves inside answers from the WAN (#363)"
# DNS (Unbound on every address, as the LAN's prefix is delegated), DHCP
# and NTP on the LAN, and a policy that would open them from the WAN if
# validation let it: the merge is refused, and the probes go unanswered
# over both families, each counted by infra:wan-services on the way.
jq -n '{ntp: {serve: ["lan"]}}' | at fw1 'cat > /tmp/ntp.json'
at fw1 'sudo sparewall merge -f /tmp/ntp.json --confirm 0' >/dev/null
jq -n '{policy: {"wan->self": {rules: {dns: {order: 100, proto: "udp", dport: 53, action: "accept"}}}}}' \
    | at fw1 'cat > /tmp/wan-dns.json'
if at fw1 'sudo sparewall merge -f /tmp/wan-dns.json --confirm 0' > merge.txt 2>&1; then
    fail "a wan->self policy accepting DNS was applied"
fi
grep -q 'never serves DNS on the WAN' merge.txt || fail "the refusal does not say why: $(cat merge.txt)"
before=$(wan_drops fw1)
wan_probe tisp 203.0.113.2 "$a"
wan_dhcp_probe tisp 203.0.113.2
[ "$(wan_drops fw1)" -gt "$before" ] \
    || fail "infra:wan-services counted none of the probes: $(at fw1 'sudo nft list chain inet sparewall input' | grep wan-services)"

log "a split horizon on the delegated LAN: IPv4 DNS only, filtered (#359)"
# Over IPv6 the client would ask at the node's link-local address, from
# its own, which no view tells apart: with a filter, the LAN's
# advertisements name no resolver, IPv6 DNS is refused, and over IPv4 the
# view blocks the internal zone but the one name allowed.
jq -n '{dns: {records: {"git.corp.example": "192.168.1.60", "db.corp.example": "192.168.1.61"},
               filters: {split: {networks: ["lan"], block: ["corp.example"], allow: ["git.corp.example"]}}}}' \
    | at fw1 'cat > /tmp/split.json'
at fw1 'sudo sparewall merge -f /tmp/split.json --confirm 0' >/dev/null
no_rdnss() { ! { ns tclient rdisc6 -1 eth0 2>/dev/null || true; } | grep -q 'Recursive DNS server'; }
wait_for 30 "the LAN's advertisements to name no resolver" no_rdnss
# Refused at once (port unreachable), not left to time out: dig says
# "connection refused" only for the ICMP error.
out=$(ns tclient dig +time=2 +tries=1 "@$ll%eth0" git.corp.example A 2>&1) || true
grep -q 'connection refused' <<<"$out" \
    || fail "IPv6 DNS on the filtered LAN was not refused: $out"
# The view's blocked names reach the resolver a moment after the apply:
# the coordinator's filter loop writes them on the applied event, then
# reloads it.
blocked() { [ "$(ns tclient dig +time=3 +tries=2 @192.168.1.2 db.corp.example A | grep -o 'status: [A-Z]*')" = "status: NXDOMAIN" ]; }
wait_for 30 "the filter to block db.corp.example over IPv4" blocked
# Only once the view is in place does the allowed name show anything.
seen=$(ns tclient dig +short +time=3 +tries=2 @192.168.1.2 git.corp.example A)
[ "$seen" = 192.168.1.60 ] || fail "the allowed git.corp.example resolved to '$seen' over IPv4"
seen=$(ns tclient dig +short +time=3 +tries=2 @192.168.1.2 nas.home.arpa A)
[ "$seen" = 192.168.1.50 ] || fail "a local record outside the blocked zone got '$seen' on the filtered LAN"
jq -n '{dns: {records: {"git.corp.example": null, "db.corp.example": null}, filters: null}}' \
    | at fw1 'cat > /tmp/split.json'
at fw1 'sudo sparewall merge -f /tmp/split.json --confirm 0' >/dev/null
rdnss() { { ns tclient rdisc6 -1 eth0 2>/dev/null || true; } | grep -q "Recursive DNS server *: *$ll"; }
wait_for 30 "the LAN's advertisements to name the node again" rdnss
seen=$(ns tclient dig +short +time=3 +tries=2 "@$ll%eth0" nas.home.arpa A)
[ "$seen" = 192.168.1.50 ] || fail "without the filter, the node's resolver over IPv6 answered '$seen'"

log "a network added to dns.networks is answered at once (#399)"
# Unbound opens its sockets only when it starts: a change of what it
# listens on restarts it, where a reload would leave it deaf there. Asked
# from the node, the query comes from the new address itself.
jq -n '{networks: {lab: {port: "lan0", vlan: 50, addresses: {fw1: "192.168.50.2/24"}}},
        zones: {lab: {networks: ["lab"]}}, dns: {networks: ["lan", "lab"]}}' \
    | at fw1 'cat > /tmp/lab.json'
at fw1 'sudo sparewall merge -f /tmp/lab.json --confirm 0' >/dev/null
lab_answers() { at fw1 'sudo sparewall lookup nas.home.arpa A --server 192.168.50.2' | grep -q '192\.168\.1\.50'; }
wait_for 30 "the resolver to answer on the new network's 192.168.50.2" lab_answers
# Health asks each address too: the LAN's, the new one and loopback.
listen_ok() {
    status fw1 | jq -e '.health.checks[] | select(.name == "dns-listen")
        | .level == "ok" and (.message | contains("on 3 addresses"))' >/dev/null
}
wait_for 60 "the dns-listen health check on all 3 addresses" listen_ok
jq -n '{networks: {lab: null}, zones: {lab: null}, dns: {networks: null}}' | at fw1 'cat > /tmp/lab.json'
at fw1 'sudo sparewall merge -f /tmp/lab.json --confirm 0' >/dev/null

log "Unbound starts with a root anchor a power loss emptied (#413)"
# Unbound rewrites root.key as it runs, with no sync: a power loss can
# leave it empty, and Unbound wouldn't start. Its start repairs it.
rk=/var/lib/containers/storage/volumes/sparewall-unbound-state/_data/root.key
at fw1 "sudo truncate -s 0 $rk && sudo systemctl restart sparewall-unbound"
nas() { at fw1 'sudo sparewall lookup nas.home.arpa A --server 192.168.1.2' | grep -q '192\.168\.1\.50'; }
wait_for 60 "Unbound to answer again" nas
at fw1 "sudo test -s $rk" || fail "root.key is still empty"
at fw1 'sudo journalctl -u sparewall-unbound --no-pager -n 50' | grep -q 'restoring the anchor this image shipped with' \
    || fail "Unbound's start said nothing of the repair: $(at fw1 'sudo journalctl -u sparewall-unbound --no-pager -n 20')"

log "IP blocklists: outbound to a listed address, inbound from one, who started it, the VPN's port, the kept copy (#379, #392, #393)"
# The ISP serves the list from its outside address. fw1 fetches it from
# there, as its own traffic doesn't pass prerouting, while the LAN client
# can no longer reach 198.18.0.1; pings from a listed ISP address are
# dropped and counted (203.0.113.3, free until the pair; .5 is the
# branch's VPN endpoint, which a list can't block), and the gateway's, though the list names it too,
# aren't: a list can't cut the site off from its gateway.
bl="$WORK/bl"
mkdir -p "$bl"
printf '# test list\n198.18.0.1\n203.0.113.3 ; listed source\n203.0.113.6 ; the gateway, which is exempt\n2001:db8:dead::/48\nnot-an-address\n' > "$bl/list.txt"
ns tisp python3 -m http.server 8088 --bind 198.18.0.1 --directory "$bl" > "$bl/http.log" 2>&1 &
echo $! > "$bl/http.pid"
ns tisp ip addr add 203.0.113.3/29 dev eth0
jq -n '{blocklists: {test: {url: "http://198.18.0.1:8088/list.txt", refresh: "15m", direction: ["inbound", "outbound"]}}}' \
    | at fw1 'cat > /tmp/bl.json'
at fw1 'sudo sparewall merge -f /tmp/bl.json --confirm 0' >/dev/null
bl_holds() { at fw1 'sudo nft list set inet sparewall bl_test_4' | grep -q '198\.18\.0\.1'; }
wait_for 90 "fw1 to load the blocklist" bl_holds
at fw1 'sudo nft list set inet sparewall bl_test_6' | grep -q '2001:db8:dead::/48' \
    || fail "the IPv6 set lacks the list's prefix: $(at fw1 'sudo nft list set inet sparewall bl_test_6')"
if ns tclient python3 "$HERE/echo.py" ask 198.18.0.1 7002 >/dev/null 2>&1; then
    fail "the client reached 198.18.0.1, which the blocklist names (outbound)"
fi
bl_count() { # direction: packets the rule dropped
    at fw1 'sudo nft list chain inet sparewall blocklists' \
        | awk -v c="blocklist:test:$1" 'index($0, c) && /ip saddr|ip daddr/ { for (i = 1; i < NF; i++) if ($i == "packets") n += $(i + 1) } END { print n + 0 }'
}
[ "$(bl_count outbound)" -gt 0 ] || fail "the outbound rule counted nothing"
in0=$(bl_count inbound)
ns tisp ping -c 3 -W 1 -I 203.0.113.3 203.0.113.2 >/dev/null 2>&1 || true
[ "$(bl_count inbound)" -gt "$in0" ] || fail "pings from the listed 203.0.113.3 weren't dropped by the blocklist"
in1=$(bl_count inbound)
ns tisp ping -c 3 -W 1 -I 203.0.113.6 203.0.113.2 >/dev/null 2>&1 || true
[ "$(bl_count inbound)" = "$in1" ] || fail "pings from the gateway, which is exempt, were dropped by the blocklist"
# A roaming VPN peer on a listed network still reaches the VPN's port
# (#393), while its datagrams to another port are dropped.
udp_from_listed() { # port: three datagrams from the listed 203.0.113.3 to fw1
    ns tisp python3 -c 'import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("203.0.113.3", 0))
for _ in range(3):
    s.sendto(b"x" * 32, ("203.0.113.2", int(sys.argv[1])))' "$1"
    sleep 1
}
in1=$(bl_count inbound)
udp_from_listed 51821
[ "$(bl_count inbound)" = "$in1" ] || fail "datagrams from the listed 203.0.113.3 to the VPN's port 51821 were dropped by the blocklist"
udp_from_listed 51999
[ "$(bl_count inbound)" -gt "$in1" ] || fail "datagrams from the listed 203.0.113.3 to port 51999 weren't dropped by the blocklist"
jq -e '.health.checks[] | select(.name == "blocklists") | .level == "ok" and (.message | contains("test: 4 entries"))' \
    <<<"$(status fw1)" >/dev/null || fail "the blocklists check: $(status fw1 | jq -c '.health.checks[] | select(.name == "blocklists")')"
# Each direction is about who starts a connection (#392). With inbound
# only, the LAN client still reaches the listed 198.18.0.1, and gets its
# replies; nothing is counted.
bl_dir() { # directions, as JSON
    jq -n --argjson d "$1" '{blocklists: {test: {direction: $d}}}' | at fw1 'cat > /tmp/bl.json'
    at fw1 'sudo sparewall merge -f /tmp/bl.json --confirm 0' >/dev/null
    wait_for 90 "fw1 to keep the blocklist" bl_holds
}
bl_dir '["inbound"]'
in2=$(bl_count inbound)
seen=$(ns tclient python3 "$HERE/echo.py" ask 198.18.0.1 7002) \
    || fail "with an inbound list only, the client can't reach the listed 198.18.0.1: its replies were dropped"
[ "$(bl_count inbound)" = "$in2" ] || fail "the replies from the listed 198.18.0.1 were counted as inbound"
# With outbound only, the listed 203.0.113.3 still reaches a port forward,
# and gets the server's replies; the client still can't call out to
# 198.18.0.1.
client=$(ns tclient ip -4 -o addr show dev eth0 | awk '{ split($4, a, "/"); print a[1]; exit }')
[ -n "$client" ] || fail "the client has no IPv4 address"
ns tclient python3 "$HERE/echo.py" whoami > /dev/null 2>&1 &
whoami=$!
jq -n --arg to "$client" '{forwards: {"bl-fwd": {proto: "tcp", dport: 7002, to: $to}}, blocklists: {test: {direction: ["outbound"]}}}' \
    | at fw1 'cat > /tmp/bl.json'
at fw1 'sudo sparewall merge -f /tmp/bl.json --confirm 0' >/dev/null
wait_for 90 "fw1 to keep the blocklist" bl_holds
out2=$(bl_count outbound)
from_listed() { # address port: a connection from the listed 203.0.113.3
    ns tisp python3 -c 'import socket, sys
c = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=5, source_address=("203.0.113.3", 0))
print(c.makefile().readline().strip(), flush=True)' "$1" "$2"
}
seen=$(from_listed 203.0.113.2 7002) \
    || fail "with an outbound list only, the listed 203.0.113.3 can't use a port forward: the server's replies were dropped"
[ "$seen" = 203.0.113.3 ] || fail "the forward's server saw '$seen', not 203.0.113.3"
[ "$(bl_count outbound)" = "$out2" ] || fail "the server's replies to the listed 203.0.113.3 were counted as outbound"
if ns tclient python3 "$HERE/echo.py" ask 198.18.0.1 7002 >/dev/null 2>&1; then
    fail "with an outbound list, the client reached the listed 198.18.0.1"
fi
[ "$(bl_count outbound)" -gt "$out2" ] || fail "the client's connection to 198.18.0.1 wasn't counted as outbound"
kill "$whoami" 2>/dev/null || true
jq -n '{forwards: {"bl-fwd": null}}' | at fw1 'cat > /tmp/bl.json'
at fw1 'sudo sparewall merge -f /tmp/bl.json --confirm 0' >/dev/null
# The kept copy: with the server gone and the set emptied, a restarted
# coordinator loads the list it kept.
kill "$(cat "$bl/http.pid")" 2>/dev/null || true
at fw1 'sudo nft flush set inet sparewall bl_test_4 && sudo systemctl restart sparewalld'
wait_for 120 "fw1 to reload the kept blocklist" bl_holds
jq -n '{blocklists: null}' | at fw1 'cat > /tmp/bl.json'
at fw1 'sudo sparewall merge -f /tmp/bl.json --confirm 0' >/dev/null
ns tisp ip addr del 203.0.113.3/29 dev eth0
seen=$(ns tclient python3 "$HERE/echo.py" ask 198.18.0.1 7002) || fail "the client cannot reach 198.18.0.1 once the blocklist is gone"

log "a device is matched by the addresses it sends from, a new temporary one too (#365)"
# The client, named by its MAC: its IPv4 lease, its SLAAC address, and a
# temporary address it takes now are each learned from its own packets,
# and a rule for the device stops all of them, while another LAN host
# still reaches the outside.
cmac=$(ns tclient cat /sys/class/net/eth0/address)
jq -n --arg m "$cmac" '{devices: {tablet: {mac: [$m]}},
    policy: {"lan->wan": {rules: {"no-tablet": {order: 50, src: "@tablet", action: "reject"}}}}}' \
    | at fw1 'cat > /tmp/dev.json'
at fw1 'sudo sparewall merge -f /tmp/dev.json --confirm 0' >/dev/null
if ns tclient python3 "$HERE/echo.py" ask 198.18.0.1 7002 >/dev/null 2>&1; then
    fail "the device reached the outside over IPv4 past its rule"
fi
# (Another LAN host, with a static address: through the node.)
ns tother ip route replace default via 192.168.1.2
ns tother python3 "$HERE/echo.py" ask 198.18.0.1 7002 >/dev/null || fail "another LAN host lost the outside"
ns tother ip route del default
dev_set() { at fw1 "sudo nft list set inet sparewall dev_tablet_$1"; }
c4=$(ns tclient ip -4 -br addr show dev eth0 | awk '{print $3}' | cut -d/ -f1)
dev_set 4 | grep -qF "$c4" || fail "the device's IPv4 address $c4 wasn't learned: $(dev_set 4)"
c6=$(client6 "$(lan_prefix)")
if ns tclient ping -6 -c 2 -W 2 2001:db8:ffff::1 >/dev/null 2>&1; then
    fail "the device reached the ISP over IPv6 past its rule"
fi
dev_set 6 | grep -q "$c6" || fail "the device's SLAAC address $c6 wasn't learned: $(dev_set 6)"
# A temporary address, new to the firewall: its first packets match.
p6=$(lan_prefix)
tmp6="${p6%::}:abcd:1234:5678:9abc"
ns tclient ip -6 addr add "$tmp6/64" dev eth0 nodad
if ns tclient ping -6 -c 2 -W 2 -I "$tmp6" 2001:db8:ffff::1 >/dev/null 2>&1; then
    fail "the device's new address $tmp6 reached the ISP past its rule"
fi
dev_set 6 | grep -q "$tmp6" || fail "the device's new address $tmp6 wasn't learned: $(dev_set 6)"
# What the node reports (#365): the device with what it learned, and
# what it sees, the client by its MAC, named as the device, from its lease.
at fw1 'sudo sparewall devices -o json' > devices.json
jq -e --arg a "$c4" --arg t "$tmp6" '.[] | select(.name == "tablet")
    | (.learned | index($a)) and (.learned | index($t))' devices.json >/dev/null \
    || fail "sparewall devices doesn't list what the device learned: $(cat devices.json)"
at fw1 'sudo sparewall devices --discovered -o json' > discovered.json
jq -e --arg m "$cmac" '.[] | select(.mac == $m)
    | .device == "tablet" and (.sources | index("lease")) and .network == "lan"' discovered.json >/dev/null \
    || fail "sparewall devices --discovered doesn't show the client: $(cat discovered.json)"
ns tclient ip -6 addr del "$tmp6/64" dev eth0
jq -n '{devices: null, policy: {"lan->wan": {rules: {"no-tablet": null}}}}' | at fw1 'cat > /tmp/dev.json'
at fw1 'sudo sparewall merge -f /tmp/dev.json --confirm 0' >/dev/null
ns tclient python3 "$HERE/echo.py" ask 198.18.0.1 7002 >/dev/null || fail "the client can't reach the outside once the device is gone"

log "a scheduled rule starts and ends on time, cutting the connections it catches (#331)"
# A two-minute schedule from the next minute, in a zone that isn't the
# node's default: the client's new connections and an established one
# stop when it starts, another LAN host's don't, and both work again when
# it ends.
zone=America/Chicago
start=$(( ($(date +%s) + 45 + 59) / 60 * 60 ))
end=$(( start + 120 ))
day=$(TZ=$zone date -d "@$start" +%a | tr A-Z a-z)
from=$(TZ=$zone date -d "@$start" +%H:%M)
to=$(TZ=$zone date -d "@$end" +%H:%M)
c4=$(ns tclient ip -4 -br addr show dev eth0 | awk '{print $3}' | cut -d/ -f1)
jq -n --arg z "$zone" --arg d "$day" --arg f "$from" --arg t "$to" --arg c "$c4" \
    '{timezone: $z, schedules: {soon: [{days: [$d], from: $f, to: $t}]},
      policy: {"lan->wan": {rules: {bedtime: {order: 60, src: $c, schedule: "soon", action: "reject"}}}}}' \
    | at fw1 'cat > /tmp/sch.json'
at fw1 'sudo sparewall merge -f /tmp/sch.json --confirm 0' >/dev/null
[ "$(at fw1 'timedatectl show --property=Timezone --value')" = "$zone" ] \
    || fail "the node's time zone isn't $zone: $(at fw1 'timedatectl show --property=Timezone --value')"
ns tclient python3 "$HERE/echo.py" ask 198.18.0.1 7002 >/dev/null || fail "the client lost the outside before its schedule started"
at fw1 'sudo sparewall health -v' | grep -q 'schedules.*soon off until' \
    || fail "health doesn't say the schedule is off: $(at fw1 'sudo sparewall health -v')"
# An established connection, open before the schedule starts.
ns tclient python3 "$HERE/echo.py" client 198.18.0.1 3 >/tmp/sch-stream.log 2>&1 &
stream=$!
sleep $(( start - $(date +%s) + 5 ))
ns tclient python3 "$HERE/echo.py" ask 198.18.0.1 7002 >/dev/null 2>&1 \
    && fail "the client made a new connection once its schedule started"
n1=$(tail -n 1 /tmp/sch-stream.log)
sleep 5
n2=$(tail -n 1 /tmp/sch-stream.log)
[ "$n1" = "$n2" ] || fail "the established connection kept going once the schedule started ($n1, then $n2)"
# The cut resets it, so it may have ended already.
kill "$stream" 2>/dev/null || true
wait "$stream" 2>/dev/null || true
ns tother ip route replace default via 192.168.1.2
ns tother python3 "$HERE/echo.py" ask 198.18.0.1 7002 >/dev/null || fail "another LAN host lost the outside during the schedule"
ns tother ip route del default
at fw1 'sudo sparewall health -v' | grep -q 'schedules.*soon on until' \
    || fail "health doesn't say the schedule is on: $(at fw1 'sudo sparewall health -v')"
at fw1 'sudo sparewall status' | grep -q 'soon .*on until .*: lan->wan:bedtime' \
    || fail "status doesn't say the schedule is on: $(at fw1 'sudo sparewall status')"
sleep $(( end - $(date +%s) + 5 ))
ns tclient python3 "$HERE/echo.py" ask 198.18.0.1 7002 >/dev/null || fail "the client can't reach the outside once its schedule ended"
jq -n '{timezone: null, schedules: null, policy: {"lan->wan": {rules: {bedtime: null}}}}' | at fw1 'cat > /tmp/sch.json'
at fw1 'sudo sparewall merge -f /tmp/sch.json --confirm 0' >/dev/null
[ "$(at fw1 'timedatectl show --property=Timezone --value')" = UTC ] || fail "the node didn't go back to UTC"

log "CAKE: uploads and downloads shaped, latency under load bounded, and all of it removed (#329)"
# The ISP's side of the WAN as a slow link with a deep buffer: 20 Mbit/s,
# up to 300 ms queued. Unshaped, a download fills that buffer and every
# other packet waits behind it (bufferbloat). Shaped just under the rate,
# the queue stays in CAKE, which keeps it short.
ns tisp tc qdisc replace dev eth0 root tbf rate 20mbit burst 32k latency 300ms
ns tisp python3 "$HERE/echo.py" bulk &
bulk=$!
sleep 1
under_load() { # the average ping, in ms, from the client while it downloads
    ns tclient python3 "$HERE/echo.py" drain 198.18.0.1 12 4 >/dev/null &
    local d=$!
    sleep 4
    ns tclient ping -c 30 -i 0.2 -W 2 198.18.0.1 | awk -F/ '/^rtt/ {printf "%d\n", $5}'
    wait "$d" || true
}
bloat=$(under_load)
[ -n "$bloat" ] && [ "$bloat" -ge 100 ] \
    || fail "the harness's slow link didn't bloat (ping under load ${bloat:-?} ms): the test proves nothing"
jq -n '{networks: {wan: {cake: {upload: "40mbit", download: "16mbit", overhead: "docsis",
                                fairness: "hosts", diffserv: "diffserv4"}}}}' \
    | at fw1 'cat > /tmp/cake.json'
at fw1 'sudo sparewall merge -f /tmp/cake.json --confirm 0' >/dev/null
shaping_ok() { at fw1 'sudo sparewall health -v' | grep -q 'shaping *ok *downloads shaped at 16mbit'; }
wait_for 60 "the shaping check to say downloads are shaped" shaping_ok
q=$(at fw1 'tc qdisc show dev wan0 root')
for want in 'qdisc cake 5357: root' 'bandwidth 40Mbit' 'diffserv4' 'dual-srchost' ' nat ' 'overhead 18' 'mpu 64' 'noatm'; do
    grep -q -- "$want" <<<"$q" || fail "the WAN's uploads' CAKE lacks \"$want\": $q"
done
q=$(at fw1 'tc qdisc show dev swifb root')
for want in 'bandwidth 16Mbit' ' ingress' 'diffserv4' 'dual-dsthost' ' nat ' 'overhead 18'; do
    grep -q -- "$want" <<<"$q" || fail "the downloads' CAKE lacks \"$want\": $q"
done
at fw1 'tc filter show dev wan0 ingress' | grep -q 'Egress Redirect to device swifb' \
    || fail "no redirect to swifb: $(at fw1 'tc filter show dev wan0 ingress')"
echo "the redirect, as tc -j reports it: $(at fw1 'tc -j filter show dev wan0 ingress')"
shaped=$(under_load)
echo "ping under load: ${bloat} ms unshaped, ${shaped:-?} ms shaped"
[ -n "$shaped" ] && [ "$shaped" -lt 60 ] && [ "$shaped" -lt $(( bloat / 3 )) ] \
    || fail "shaping didn't bound the latency under load: ${bloat} ms unshaped, ${shaped:-?} ms shaped"
# fairness: hosts: a host with eight downloads and one with one share
# the link about equally (CAKE finds each inside host behind the NAT).
ns tother ip route replace default via 192.168.1.2
ns tclient python3 "$HERE/echo.py" drain 198.18.0.1 12 8 > "$WORK/many.txt" &
m=$!
ns tother python3 "$HERE/echo.py" drain 198.18.0.1 12 1 > "$WORK/one.txt" &
o=$!
wait "$m" || true
wait "$o" || true
ns tother ip route del default
many=$(cat "$WORK/many.txt") one=$(cat "$WORK/one.txt")
echo "downloads with fairness: hosts: ${many:-?} bytes over 8 connections, ${one:-?} over 1"
[ -n "$many" ] && [ -n "$one" ] && [ "$one" -gt 0 ] \
    && awk -v a="$many" -v b="$one" 'BEGIN { r = a / b; exit !(r > 0.6 && r < 1.6) }' \
    || fail "the two hosts didn't share the downloads: ${many:-?} bytes over 8 connections, ${one:-?} over 1"
# A rule's priority (#329): the connection's packets land in CAKE's voice
# tin, the uploads' on wan0 and the replies' on swifb (diffserv4: bulk,
# best effort, video, voice, in that order).
# Bound to the address the client sends to: unbound, its replies would
# leave from eth0's address, and match no connection.
ns tisp python3 "$HERE/echo.py" udpserver 198.18.0.1 &
udp=$!
jq -n '{policy: {"lan->wan": {rules: {calls: {order: 40, proto: "udp", dport: 7001,
                                              priority: "voice", action: "accept"}}}}}' \
    | at fw1 'cat > /tmp/prio.json'
at fw1 'sudo sparewall merge -f /tmp/prio.json --confirm 0' >/dev/null
voice() { # dev: packets CAKE sent in its voice tin
    at fw1 "tc -s -j qdisc show dev $1 root" | jq '[.[] | select(.kind == "cake") | .tins[3].sent_packets] | first // 0'
}
up0=$(voice wan0) down0=$(voice swifb)
got=$(ns tclient python3 "$HERE/echo.py" udpburst 198.18.0.1 200)
up1=$(voice wan0) down1=$(voice swifb)
echo "voice tin: ${got:-?} of 200 echoed; uploads $up0 -> $up1, downloads $down0 -> $down1"
[ "${got:-0}" -ge 150 ] || fail "the UDP echo answered only ${got:-0} of 200"
[ $(( up1 - up0 )) -ge 150 ] && [ $(( down1 - down0 )) -ge 150 ] \
    || fail "a voice rule's traffic didn't land in the voice tin: uploads $up0 -> $up1, downloads $down0 -> $down1
$(at fw1 'tc -s qdisc show dev wan0 root; tc -s qdisc show dev swifb root' 2>&1)"
kill "$udp" 2>/dev/null || true
wait "$udp" 2>/dev/null || true
jq -n '{policy: {"lan->wan": {rules: {calls: null}}}}' | at fw1 'cat > /tmp/prio.json'
at fw1 'sudo sparewall merge -f /tmp/prio.json --confirm 0' >/dev/null
# Removed, what networkd leaves is removed too.
jq -n '{networks: {wan: {cake: null}}}' | at fw1 'cat > /tmp/cake.json'
at fw1 'sudo sparewall merge -f /tmp/cake.json --confirm 0' >/dev/null
unshaped() {
    ! at fw1 'tc qdisc show dev wan0' | grep -qE 'qdisc (cake|ingress)' \
        && ! at fw1 'ip link show dev swifb' >/dev/null 2>&1
}
for _ in $(seq 1 10); do unshaped && break; sleep 3; done
unshaped || fail "the WAN's shaping is still there once removed:
$(at fw1 'tc qdisc show dev wan0; tc filter show dev wan0 ingress; ip -br link show dev swifb' 2>&1)
$(at fw1 'sudo journalctl -u sparewalld -g shaping --no-pager -n 20' 2>&1)"
at fw1 'sudo sparewall health -v' | grep -q '^ *shaping' && fail "a shaping check without shaping"
kill "$bulk" 2>/dev/null || true
wait "$bulk" 2>/dev/null || true
ns tisp tc qdisc del dev eth0 root

log "caps: a device held to its rates beside one at full speed, its priorities kept, a network's cap for each device, over IPv6 too, and all of it removed (#330)"
ns tisp python3 "$HERE/echo.py" bulk &
bulk=$!
ns tisp python3 "$HERE/echo.py" sink &
sink=$!
ns tisp python3 "$HERE/echo.py" udpserver 198.18.0.1 &
udp=$!
ns tother ip route replace default via 192.168.1.2
sleep 1
# The WAN shaped well above the caps, with priority tins; the client capped
# by its MAC, and a voice rule.
jq -n --arg m "$cmac" '{networks: {wan: {cake: {upload: "400mbit", download: "400mbit", diffserv: "diffserv4"}}},
        devices: {laptop: {mac: [$m], cap: {down: "4mbit", up: "2mbit"}}},
        policy: {"lan->wan": {rules: {calls: {order: 40, proto: "udp", dport: 7001,
                                              priority: "voice", action: "accept"}}}}}' \
    | at fw1 'cat > /tmp/caps.json'
at fw1 'sudo sparewall merge -f /tmp/caps.json --confirm 0' >/dev/null
tree() { at fw1 "tc qdisc show dev $1 root" | grep -q 'qdisc htb 5343: root'; }
trees() { tree wan0 && tree lan0 && at fw1 'tc class show dev wan0; tc class show dev lan0' | grep -c 'parent 5343:1' | grep -qx 4; }
wait_for 60 "the caps' trees on wan0 and lan0" trees
at fw1 'tc class show dev wan0' | grep -q 'class htb 5343:3 parent 5343:1 .*ceil 2Mbit' \
    || fail "no upload class at the laptop's cap: $(at fw1 'tc class show dev wan0')"
at fw1 'tc class show dev lan0' | grep -q 'class htb 5343:3 parent 5343:1 .*ceil 4Mbit' \
    || fail "no download class at the laptop's cap: $(at fw1 'tc class show dev lan0')"
# Downloads at once: the capped client near 4 Mbit/s (5 MB in 10 s), the
# other host well beyond it.
ns tclient python3 "$HERE/echo.py" drain 198.18.0.1 10 4 > "$WORK/capped.txt" &
m=$!
ns tother python3 "$HERE/echo.py" drain 198.18.0.1 10 4 > "$WORK/free.txt" &
o=$!
wait "$m" || true
wait "$o" || true
capped=$(cat "$WORK/capped.txt") free=$(cat "$WORK/free.txt")
echo "downloads with a 4 Mbit/s cap: ${capped:-?} bytes capped, ${free:-?} uncapped in 10 s"
[ -n "$capped" ] && [ -n "$free" ] \
    && awk -v c="$capped" -v f="$free" 'BEGIN { exit !(c > 3500000 && c < 6000000 && f > 3 * c) }' \
    || fail "the download cap didn't hold: ${capped:-?} bytes capped (about 5000000 expected), ${free:-?} uncapped"
up=$(ns tclient python3 "$HERE/echo.py" upload 198.18.0.1 10)
upfree=$(ns tother python3 "$HERE/echo.py" upload 198.18.0.1 10)
echo "uploads with a 2 Mbit/s cap: ${up:-?} bytes capped, ${upfree:-?} uncapped in 10 s"
[ -n "$up" ] && [ -n "$upfree" ] \
    && awk -v c="$up" -v f="$upfree" 'BEGIN { exit !(c > 1700000 && c < 3000000 && f > 3 * c) }' \
    || fail "the upload cap didn't hold: ${up:-?} bytes capped (about 2500000 expected), ${upfree:-?} uncapped"
# Its voice traffic keeps its tin within the cap: the laptop's class's
# CAKE counts it, both ways.
voice() { # dev: packets the laptop's class's CAKE sent in its voice tin
    at fw1 "tc -s -j qdisc show dev $1" | jq '[.[] | select(.kind == "cake" and .parent == "5343:3") | .tins[3].sent_packets] | first // 0'
}
up0=$(voice wan0) down0=$(voice lan0)
got=$(ns tclient python3 "$HERE/echo.py" udpburst 198.18.0.1 200)
up1=$(voice wan0) down1=$(voice lan0)
echo "capped voice: ${got:-?} of 200 echoed; uploads $up0 -> $up1, downloads $down0 -> $down1"
[ "${got:-0}" -ge 150 ] || fail "the UDP echo answered only ${got:-0} of 200"
[ $(( up1 - up0 )) -ge 150 ] && [ $(( down1 - down0 )) -ge 150 ] \
    || fail "a capped device's voice traffic didn't land in its class's voice tin: uploads $up0 -> $up1, downloads $down0 -> $down1
$(at fw1 'tc -s qdisc show dev wan0; tc -s qdisc show dev lan0' 2>&1)"
# /metrics: the laptop's classes and their CAKE's tins, and the WAN's
# downloads' tins on the IFB.
token=$(at fw1 'sudo sparewall token create ci-caps --role monitor -q')
metrics() { at fw1 "curl -sfk -H 'Authorization: Bearer $token' https://localhost/metrics"; }
sample() { # text, series: its value, or nothing
    printf '%s\n' "$1" | awk -v s="$2" 'index($0, s " ") == 1 { print $2 }'
}
m=$(metrics) || fail "/metrics refused a monitor token"
laptop='network="wan",direction="upload",device="laptop"'
[ "$(sample "$m" "sparewall_cap_bits_per_second{$laptop}")" = 2000000 ] \
    || fail "no upload cap for the laptop in /metrics: $(printf '%s\n' "$m" | grep '^sparewall_cap' | head -20)"
sent=$(sample "$m" "sparewall_cap_sent_bytes_total{$laptop}")
over=$(sample "$m" "sparewall_cap_overlimits_total{$laptop}")
[ "${sent:-0}" -gt 1700000 ] && [ "${over:-0}" -gt 0 ] \
    || fail "the laptop's upload class's counters: ${sent:-none} bytes, ${over:-none} overlimits"
v=$(sample "$m" 'sparewall_cake_sent_packets_total{network="lan",direction="download",device="laptop",tin="voice"}')
[ "${v:-0}" -ge 150 ] || fail "the laptop's downloads' voice tin in /metrics: ${v:-none}
$(printf '%s\n' "$m" | grep '^sparewall_cake' | head -40)"
d=$(sample "$m" 'sparewall_cake_sent_bytes_total{network="wan",direction="download",tin="best-effort"}')
[ "${d:-0}" -gt 0 ] || fail "no downloads in the IFB's best-effort tin in /metrics: ${d:-none}"
# The laptop's rate against its cap, as the devices' states show it: the
# node looks every 10 s, so a download held at its cap for longer.
ns tclient python3 "$HERE/echo.py" drain 198.18.0.1 25 4 >/dev/null &
drain=$!
sleep 22
at fw1 'sudo sparewall devices -o json' > devices.json
wait "$drain" 2>/dev/null || true
jq -e '.[] | select(.name == "laptop") | .cap_down == 4000000 and .cap_up == 2000000
       and .rate_down > 2500000 and .rate_down < 5000000' devices.json >/dev/null \
    || fail "sparewall devices doesn't show the laptop's rate against its cap: $(jq -c '.[] | select(.name == "laptop")' devices.json)"
echo "the laptop's download rate as shown: $(jq '.[] | select(.name == "laptop") | .rate_down' devices.json) bit/s of 4000000"
# A new rate for a cap that's there (#491): the same classes, set in
# place, as the kernel shows them, with the queues kept (the same
# handles) and the shaping check ok.
leaf() { at fw1 "tc qdisc show dev $1 parent $2" | awk '{print $2, $3}'; }
shaping_fine() { at fw1 'sudo sparewall health -v' | grep -qE '^ *shaping +ok'; }
before_down=$(leaf lan0 5343:3) before_up=$(leaf wan0 5343:3)
jq -n --arg m "$cmac" '{devices: {laptop: {mac: [$m], cap: {down: "3mbit", up: "1mbit"}}}}' \
    | at fw1 'cat > /tmp/caps.json'
at fw1 'sudo sparewall merge -f /tmp/caps.json --confirm 0' >/dev/null
recapped() {
    at fw1 'tc class show dev lan0' | grep -q 'class htb 5343:3 parent 5343:1 .*ceil 3Mbit' \
        && at fw1 'tc class show dev wan0' | grep -q 'class htb 5343:3 parent 5343:1 .*ceil 1Mbit'
}
wait_for 60 "the laptop's classes at its new cap" recapped
sleep 15 # more than a round: a failing tree would have said so by now
shaping_fine || fail "the shaping check after a cap's new rate: $(at fw1 'sudo sparewall health -v' | grep shaping)
$(at fw1 'sudo journalctl -u sparewalld -g shaping --no-pager -n 10' 2>&1)"
[ "$(leaf lan0 5343:3)" = "$before_down" ] && [ "$(leaf wan0 5343:3)" = "$before_up" ] \
    || fail "the laptop's queues were rebuilt, not changed in place: $before_down -> $(leaf lan0 5343:3), $before_up -> $(leaf wan0 5343:3)"
# A network's cap, for each address in its pool: the client, by its lease,
# with no device named.
jq -n '{devices: null, networks: {lan: {device_cap: {down: "3mbit"}}}}' | at fw1 'cat > /tmp/caps.json'
at fw1 'sudo sparewall merge -f /tmp/caps.json --confirm 0' >/dev/null
# Its lease renewed after the apply: a client's class is there already.
c=$(lease tclient)
cls=$(at fw1 'sudo nft list map inet sparewall caps_4' | grep -o "$c : 5343:[0-9a-f]*" | sed 's/.*: //')
[ -n "$cls" ] || fail "the client's lease $c isn't in caps_4: $(at fw1 'sudo nft list map inet sparewall caps_4' | head -20)"
class_ok() { at fw1 'tc class show dev lan0' | grep -q "class htb $cls parent 5343:1 .*ceil 3Mbit"; }
wait_for 60 "the client's address's class at 3 Mbit/s" class_ok
capped=$(ns tclient python3 "$HERE/echo.py" drain 198.18.0.1 10 4)
echo "downloads with the network's 3 Mbit/s cap: ${capped:-?} bytes in 10 s"
[ -n "$capped" ] && [ "$capped" -gt 2600000 ] && [ "$capped" -lt 4500000 ] \
    || fail "the network's cap didn't hold for the client: ${capped:-?} bytes (about 3750000 expected)"
# Its IPv6 too, in the same class, by its MAC: learned from the IPv4
# packets it has sent, then from its first IPv6 packet.
capped6=$(ns tclient python3 "$HERE/echo.py" drain 2001:db8:ffff::1 10 4)
echo "IPv6 downloads with the network's 3 Mbit/s cap: ${capped6:-?} bytes in 10 s"
learned=$(at fw1 'sudo nft list map inet sparewall caps_mac; sudo nft list map inet sparewall caps_6' 2>&1)
echo "$learned" | grep -qE "$cmac [^,]*: $cls(,| |$)" \
    || fail "the client's MAC isn't learned in its class $cls: $learned"
[ -n "$capped6" ] && [ "$capped6" -gt 2600000 ] && [ "$capped6" -lt 4500000 ] \
    || fail "the network's cap didn't hold for the client's IPv6: ${capped6:-?} bytes (about 3750000 expected)
$learned"
addr="network=\"lan\",direction=\"download\",address=\"$c\""
m=$(metrics) || fail "/metrics refused a monitor token"
[ "$(sample "$m" "sparewall_cap_bits_per_second{$addr}")" = 3000000 ] \
    && [ "$(sample "$m" "sparewall_cap_sent_bytes_total{$addr}")" -gt 2600000 ] \
    || fail "the client's address's class in /metrics: $(printf '%s\n' "$m" | grep '^sparewall_cap' | head -20)"
tree wan0 && fail "a download-only cap left a tree on the WAN"
# A new rate for the network's cap (#491): each address's fq_codel queue
# (flows 64, which can't be changed) kept, the classes at the new rate.
before=$(leaf lan0 "$cls")
jq -n '{networks: {lan: {device_cap: {down: "2mbit"}}}}' | at fw1 'cat > /tmp/caps.json'
at fw1 'sudo sparewall merge -f /tmp/caps.json --confirm 0' >/dev/null
recapped() { at fw1 'tc class show dev lan0' | grep -q "class htb $cls parent 5343:1 .*ceil 2Mbit"; }
wait_for 60 "the client's address's class at the network's new cap" recapped
sleep 15
shaping_fine || fail "the shaping check after the network cap's new rate: $(at fw1 'sudo sparewall health -v' | grep shaping)
$(at fw1 'sudo journalctl -u sparewalld -g shaping --no-pager -n 10' 2>&1)"
[ "$(leaf lan0 "$cls")" = "$before" ] \
    || fail "the address's queue was rebuilt, not changed in place: $before -> $(leaf lan0 "$cls")"
# Removed, the trees go.
jq -n '{networks: {wan: {cake: null}, lan: {device_cap: null}}, policy: {"lan->wan": {rules: {calls: null}}}}' \
    | at fw1 'cat > /tmp/caps.json'
at fw1 'sudo sparewall merge -f /tmp/caps.json --confirm 0' >/dev/null
untreed() { ! tree lan0 && ! tree wan0; }
for _ in $(seq 1 10); do untreed && break; sleep 3; done
untreed || fail "the caps' trees are still there once removed:
$(at fw1 'tc qdisc show dev lan0; tc qdisc show dev wan0' 2>&1)
$(at fw1 'sudo journalctl -u sparewalld -g shaping --no-pager -n 20' 2>&1)"
ns tother ip route del default
for p in "$bulk" "$sink" "$udp"; do kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; done

log "a rule names a host by its suffix in the delegated prefix (#245)"
# The client is also a server at ::20 in the LAN's /64, an address it
# sets itself (a static token), and the ISP may reach its echo port there
# only: the rule follows the prefix, whatever the ISP delegates.
ns tclient ip -6 addr add "${p1}20/64" dev eth0 nodad
# Until the suite ends (its cleanup stops every echo.py).
ns tclient python3 "$HERE/echo.py" server &
jq -n '{objects: {nas6: {type: "ipv6", suffixes: {lan: ["::20"]}}},
        policy: {"wan->lan": {action: "drop", rules: {
            echo: {order: 100, proto: "tcp", dport: 7000, dst: "@nas6", action: "accept"}}}}}' \
    | at fw1 'cat > /tmp/nas6.json'
at fw1 'sudo sparewall merge -f /tmp/nas6.json --confirm 0' >/dev/null
echoes() { # namespace, address: an echo from port 7000 there
    ns "$1" timeout 5 bash -c "exec 3<>/dev/tcp/$2/7000 && echo hello >&3 && read -r l <&3 && [ \"\$l\" = hello ]" 2>/dev/null
}
nas6_holds() { at fw1 'sudo nft list set inet sparewall nas6' | grep -q "$1"; }
wait_for 30 "the nas6 set to hold ${p1}20" nas6_holds "${p1}20"
wait_for 30 "the ISP to reach the client's echo port at ${p1}20" echoes tisp "${p1}20"
if echoes tisp "$c6"; then
    fail "the ISP reached the client's echo port at its SLAAC address $c6, which the rule does not name"
fi

log "management over IPv6: the admin's SSH and HTTPS, by its address in management.sources (#246)"
# Over the LAN's link-local addresses, which the admin and another host
# have from their MACs.
admin_ll=$(lladdr tadmin)
[ -n "$admin_ll" ] || fail "the admin has no link-local address on the LAN"
# management.sources names IPv4 only: nothing over IPv6.
if tcp6 tadmin "$ll%eth0" 22; then
    fail "the admin reached the node's SSH over IPv6 while management.sources names IPv4 only"
fi
jq -n --arg a "$admin_ll" '{management: {sources: ["192.168.1.10", $a]}}' | at fw1 'cat > /tmp/mgmt6.json'
at fw1 'sudo sparewall merge -f /tmp/mgmt6.json --confirm 0' >/dev/null
wait_for 30 "the admin's SSH over IPv6 ($admin_ll to $ll)" tcp6 tadmin "$ll%eth0" 22
tcp6 tadmin "$ll%eth0" 443 || fail "the admin cannot reach the node's HTTPS over IPv6"
for port in 22 443; do
    if tcp6 tother "$ll%eth0" "$port"; then
        fail "another LAN host reached the node's port $port over IPv6"
    fi
done
# And the node's address in the /64, ::1, from the admin's own there.
ns tadmin ip -6 addr add "${p1}10/64" dev eth0 nodad
jq -n --arg a "$admin_ll" --arg g "${p1}10" '{management: {sources: ["192.168.1.10", $a, $g]}}' \
    | at fw1 'cat > /tmp/mgmt6.json'
at fw1 'sudo sparewall merge -f /tmp/mgmt6.json --confirm 0' >/dev/null
wait_for 30 "the admin's SSH over IPv6 at ${p1}1" tcp6 tadmin "${p1}1" 22 "${p1}10"
# IPv4 management is as it was.
at fw1 true || fail "the admin lost SSH over IPv4"

log "a new delegated prefix renumbers the LAN, and the client follows (#214)"
kea6_stop
kea6_start tisp 2001:db8:200::
ns tisp ip -6 route add 2001:db8:200::/48 via "$a" dev eth0
# As an ISP renumbers: at its next renewal (the leases above are short)
# fw1 asks the server, which no longer holds its binding, and is given
# another prefix. (networkctl renew is DHCPv4's only, and a reconfigure
# restarts the client, which no ISP does.)
new_prefix() { local p; p=$(lan_prefix); [ -n "$p" ] && [ "$p" != "$p1" ]; }
wait_for 120 "a new prefix on fw1's LAN" new_prefix
p2=$(lan_prefix)
case $p2 in 2001:db8:200:1::) ;; *) fail "the LAN's new prefix is $p2, not subnet 1 of 2001:db8:200::/56" ;; esac
wait_for 60 "the client's address in $p2/64" client6 "$p2"
# networkd moves to the new prefix but would not announce the old one as
# deprecated (systemd #29651): the coordinator adds it with a preferred
# lifetime of 0 (#232), so the client stops picking its old address.
ns tclient rdisc6 -1 eth0 > ra.txt 2>&1 || true
grep -q "Prefix *: *${p2}/64" ra.txt || fail "the RA does not announce $p2/64: $(cat ra.txt)"
wait_for 30 "the old prefix $p1/64 announced as deprecated" deprecated_in_ra tclient "$p1"
wait_for 30 "the client's address in $p1/64 deprecated" old_deprecated tclient "$p1"
# The rule by suffix follows: ::20 in the new /64, and in the old one
# while it is announced as deprecated.
ns tclient ip -6 addr add "${p2}20/64" dev eth0 nodad
wait_for 30 "the nas6 set to hold ${p2}20" nas6_holds "${p2}20"
nas6_holds "${p1}20" || fail "the nas6 set dropped ${p1}20 while it is deprecated: $(at fw1 'sudo nft list set inet sparewall nas6')"
wait_for 30 "the ISP to reach the client's echo port at ${p2}20" echoes tisp "${p2}20"
# Its source is the new address now, without asking for it.
c6=$(client6 "$p2")
wait_for 30 "the client to reach the ISP from the new prefix ($c6)" \
    ns tclient ping -6 -c 1 -W 2 2001:db8:ffff::1
src=$(ns tclient ip -6 route get 2001:db8:ffff::1 | grep -o 'src [0-9a-f:]*' | cut -d' ' -f2)
[ "$src" = "$c6" ] || fail "the client's source for the ISP is $src, not its new address $c6"
wait_for 60 "fw1 healthy with IPv6 inside" healthy fw1
wait_for 30 "status to show the LAN advertising $p2/64" lan_status_prefix "$p2"
V6_DUMP=
isp6_stop
stop_vm fw1

# --- 2. pair ---------------------------------------------------------------
log "a pair of two-NIC nodes, the sync tunnel over the LAN"
boot "${FW1[@]}"
boot "${FW2[@]}"
wait_for 900 "fw1 SSH over the LAN" at fw1 true
wait_for 900 "fw2 SSH over the LAN" at fw2 true
k1=$(status fw1 | jq -r .sync.sync_public_key)
k2=$(status fw2 | jq -r .sync.sync_public_key)
cat > pair.yaml <<EOF
schema: 1
cluster:
  nodes: [fw1, fw2]
  sync_network: lan
  sync_keys: { fw1: "$k1", fw2: "$k2" }
  vrrp:
    priority: { fw1: 110, fw2: 100 }
management:
  network: lan
  sources: [192.168.1.10]
ports:
  fw1:
    wan0: { nic: "${FW1[1]}" }
    lan0: { nic: "${FW1[2]}" }
  fw2:
    wan0: { nic: "${FW2[1]}" }
    lan0: { nic: "${FW2[2]}" }
networks:
  wan:
    port: wan0
    role: wan
    addresses: { fw1: 203.0.113.2/29, fw2: 203.0.113.3/29 }
    vip: 203.0.113.1/29
    vrid: 10
    gateway: 203.0.113.6
  lan:
    port: lan0
    role: management
    addresses: { fw1: 192.168.1.2/24, fw2: 192.168.1.3/24 }
    vip: 192.168.1.1/24
    vrid: 20
zones:
  wan: { networks: [wan] }
  lan: { networks: [lan] }
  egress: {}
vpn_clients:
  egress:
    private_key: secret:egress-key
    addresses: [10.64.0.2/32]
    zone: egress
    peer: { public_key: "$(cat prov.pub)", endpoint: "203.0.113.4:51820" }
    route: { networks: [lan] }
policy:
  lan->wan: { action: accept, nat: { snat: 203.0.113.1 } }
  lan->egress: { action: accept }
  lan->self:
    action: drop
    rules:
      ping: { order: 100, proto: icmp, icmp_type: [echo-request], action: accept }
      dns: { order: 200, proto: udp, dport: 53, action: accept }
  wan->self: { action: drop }
dhcp:
  lan:
    pool: 192.168.1.100-192.168.1.199
    reservations:
      admin: { mac: "$ADMIN_MAC", address: 192.168.1.10, hostname: admin }
EOF
# The client's key, set on fw1 alone: fw2 gets it as a cluster secret.
at fw1 'sudo sparewall secret set egress-key' < egress.key
for n in fw1 fw2; do
    at "$n" 'cat > /tmp/pair.yaml' < pair.yaml
    at "$n" 'sudo sparewall apply -f /tmp/pair.yaml --confirm 0' || true
done
sleep 5
wait_for 300 "fw1 in sync" in_sync fw1
wait_for 120 "fw2 in sync" in_sync fw2
wait_for 120 "fw1 master" is_master fw1
[ "$(role fw2)" = BACKUP ] || fail "fw2 is $(role fw2), not BACKUP"
at fw1 'sudo wg show swsync endpoints' | grep -q '192.168.1.3:' \
    || fail "fw1's sync tunnel does not go to fw2's LAN address: $(at fw1 'sudo wg show swsync endpoints')"
# The client's key crosses to fw2 only once the tunnel has a post-quantum
# key (#512).
pq_keyed() {
    status "$1" | jq -e '.health.checks[] | select(.name == "sync-pq")
        | .message | startswith("post-quantum key exchanged")' >/dev/null
}
for n in fw1 fw2; do wait_for 180 "$n's post-quantum key on the sync tunnel" pq_keyed "$n"; done
fw2_has_key() { grep -qw egress-key <<<"$(at fw2 'sudo sparewall secret list')"; }
wait_for 60 "the client's key on fw2" fw2_has_key

log "a lease replicated over the LAN (Kea HA in the tunnel)"
ns tclient ip addr flush dev eth0
LEASE=$(lease tclient)
fw2_has_lease() { at fw2 "sudo grep -q '^$LEASE,02:00:00:00:21:30' $LEASES"; }
wait_for 60 "fw2 holds the lease of $LEASE" fw2_has_lease

log "a device on the pair: its rule, and the address the master learns (#365)"
# Its rule rejects the client's pings to the gateway address, which
# nothing else here needs; another LAN host still pings it.
cmac=$(ns tclient cat /sys/class/net/eth0/address)
jq -n --arg m "$cmac" '{devices: {tablet: {mac: [$m]}}, policy: {"lan->self": {rules: {"no-tablet-ping":
        {order: 50, proto: "icmp", icmp_type: ["echo-request"], src: "@tablet", action: "reject"}}}}}' \
    | at fw1 'cat > /tmp/dev.json'
at fw1 'sudo sparewall merge -f /tmp/dev.json --confirm 0' >/dev/null
wait_for 120 "fw2 in sync with the device" in_sync fw2
if ns tclient ping -c 2 -W 2 192.168.1.1 >/dev/null 2>&1; then
    fail "the device pinged the gateway address past its rule"
fi
ns tother ping -c 2 -W 2 192.168.1.1 >/dev/null || fail "another LAN host cannot ping the gateway address"
dev_holds() { at "$1" 'sudo nft list set inet sparewall dev_tablet_4' | grep -qF "$LEASE"; }
dev_holds fw1 || fail "fw1 didn't learn the device's $LEASE: $(at fw1 'sudo nft list set inet sparewall dev_tablet_4')"
devices_ok() { at "$1" 'sudo sparewall health -v -o json' | jq -e '.checks[] | select(.name == "devices") | .level == "ok"' >/dev/null; }
wait_for 90 "fw1's devices check" devices_ok fw1

log "the WireGuard client on the master only (#149)"
wait_for 60 "fw1 connects to the provider" prov_session
[ "$(at fw2 'cat /sys/class/net/egress/operstate' 2>/dev/null)" != up ] || fail "fw2, the backup, has the provider's tunnel up"
at fw2 'ip -br link show egress' | grep -q 'DOWN' || fail "fw2's client link is not down: $(at fw2 'ip -br link show egress')"
wait_for 30 "the LAN reaches the outside through the provider" via_provider

log "a connection through the pair, replicated over the LAN"
ns tclient python3 "$HERE/echo.py" client 198.18.0.1 > flow.log 2>&1 &
echoes() { tail -1 flow.log | grep -qE '^[0-9]+$' && tail -1 flow.log; }
sleep 3
before=$(echoes) || fail "no echoes through fw1: $(cat flow.log)"
replicated() { at fw2 'sudo conntrackd -C /run/sparewall/conntrackd/conntrackd.conf -e' | grep -q 'dport=7000'; }
wait_for 30 "the connection in fw2's conntrackd cache" replicated

log "failover: fw1 goes; fw2 takes the gateway and the provider's tunnel, and the connection carries on"
# Both nodes are the same client, with the same tunnel address, whose
# translation the provider keeps: the new master takes the tunnel up and
# the replicated connection goes on through it.
t0=$(date +%s)
stop_vm fw1
wait_for 120 "fw2 master" is_master fw2
advanced() { local n; n=$(echoes) && [ "$n" -gt "$before" ]; }
wait_for 60 "the connection to carry on through fw2" advanced
grep -q broken flow.log && fail "the connection broke in the failover: $(tail -5 flow.log)"
moved() { [ "$(ns tprov wg show wg0 latest-handshakes | awk '{print $2}')" -ge "$t0" ]; }
wait_for 60 "fw2 connects to the provider" moved
echo "  the provider saw fw2 $(( $(ns tprov wg show wg0 latest-handshakes | awk '{print $2}') - t0 )) s after fw1 went"
wait_for 30 "the LAN reaches the outside through the provider from fw2" via_provider

log "the client renews its lease from fw2"
# Kea's standby serves once it finds its partner gone, which takes a
# while: asked until it answers.
same_lease() {
    ns tclient busybox udhcpc -i eth0 -n -q -t 3 -T 3 -s "$WORK/udhcpc.sh" >/dev/null 2>&1 || return 1
    [ "$(ns tclient ip -4 -br addr show dev eth0 | awk '{print $3}' | cut -d/ -f1)" = "$LEASE" ]
}
wait_for 180 "the client to renew $LEASE from fw2" same_lease

log "the device after the failover: fw2 learns it from its own packets, and its rule holds (#365)"
# Nothing is synced: fw2 learns the device from the first packet it
# routes for it, which its rule already matches.
if ns tclient ping -c 2 -W 2 192.168.1.1 >/dev/null 2>&1; then
    fail "the device pinged the gateway address past its rule on fw2"
fi
dev_holds fw2 || fail "fw2 didn't learn the device's $LEASE: $(at fw2 'sudo nft list set inet sparewall dev_tablet_4')"
wait_for 90 "fw2's devices check" devices_ok fw2
log "two-NIC PASS (standalone, and a pair with management and sync on the LAN)"
