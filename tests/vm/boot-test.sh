#!/bin/bash
# Boot a Sparewall image in a VM and check bootstrap mode, a first apply
# confirmed over a fresh connection, and the automatic revert of an
# unconfirmed change.
#
#   tests/vm/boot-test.sh IMAGE [WORKDIR]
#
# Needs root (podman for bootc-image-builder, KVM), qemu-system-x86_64,
# swtpm and OVMF (the node boots UEFI with a TPM 2.0, so secrets are
# sealed to it).
set -euo pipefail

IMAGE=${1:?usage: boot-test.sh IMAGE [WORKDIR]}
WORK=${2:-$(mktemp -d)}
HERE=$(cd "$(dirname "$0")" && pwd)
SSH_PORT=${SSH_PORT:-2222}
MAC=52:54:00:12:34:56
mkdir -p "$WORK/output"
cd "$WORK"

log() { printf '\n=== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
# dump() is defined below; a failure before it (the disk build) is reported as is.
trap 'declare -F dump >/dev/null && dump' ERR

log "building a qcow2 from $IMAGE"
"$HERE/build-disk.sh" "$IMAGE" "$WORK"
cp output/qcow2/disk.qcow2 vm.qcow2

# shellcheck source=conformance.sh
. "$HERE/conformance.sh"
setup_trunk

log "booting"
rm -f id_ed25519 id_ed25519.pub
ssh-keygen -q -t ed25519 -N '' -f id_ed25519
cat > identity.json <<JSON
{"node": "fw1", "ssh_keys": ["$(cat id_ed25519.pub)"], "management": {"nic": "$MAC"}}
JSON
CRED=$(base64 -w0 identity.json)
# A software TPM 2.0 for the node; it ends when QEMU does. A new state
# directory is a new TPM, as on reinstalled hardware.
start_tpm() {
    rm -rf tpm tpm.sock
    mkdir tpm
    swtpm socket --tpm2 --tpmstate dir="$WORK/tpm" \
        --ctrl type=unixio,path="$WORK/tpm.sock" --terminate --daemon
    local deadline=$((SECONDS + 10))
    until [ -S tpm.sock ]; do
        [ $SECONDS -lt $deadline ] || fail "swtpm did not start"
        sleep 0.2
    done
}
# UEFI, as on real nodes: the firmware's TPM event log is part of what
# systemd checks before it seals to the TPM.
OVMF_CODE=${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}
OVMF_VARS=${OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}
start_vm() {
    start_tpm
    # The firmware's variables are the machine's own: fresh for a new
    # install, kept across a reboot (QEMU keeps running).
    cp "$OVMF_VARS" efivars.fd
    sudo qemu-system-x86_64 \
        -machine q35,accel=kvm -cpu host -m 2048 -smp 2 \
        -drive "if=pflash,format=raw,readonly=on,file=$OVMF_CODE" \
        -drive if=pflash,format=raw,file=efivars.fd \
        -drive file=vm.qcow2,if=virtio,format=qcow2 \
        -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22" \
        -device "virtio-net-pci,netdev=n0,mac=$MAC" \
        -netdev tap,id=n1,ifname=swtap0,script=no,downscript=no \
        -device virtio-net-pci,netdev=n1,mac=52:54:00:12:34:57 \
        -chardev "socket,id=chrtpm,path=$WORK/tpm.sock" \
        -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-crb,tpmdev=tpm0 \
        -device virtio-serial-pci \
        -chardev "socket,id=qga0,path=$WORK/qga.sock,server=on,wait=off" \
        -device virtserialport,chardev=qga0,name=org.qemu.guest_agent.0 \
        -smbios "type=11,value=io.systemd.credential.binary:sparewall.identity=$CRED" \
        -display none -serial file:serial.log \
        -pidfile qemu.pid -daemonize
}
start_vm

cleanup() {
    local rc=$?
    if [ $rc -ne 0 ]; then
        vm 'systemctl --failed --no-legend; sudo journalctl -b -u sparewall-early -u sparewalld -u systemd-networkd --no-pager | tail -80' 2>/dev/null || true
    fi
    if [ -f qemu.pid ]; then sudo kill "$(sudo cat qemu.pid)" 2>/dev/null || true; fi
    pkill -f "tpmstate dir=$WORK/tpm" 2>/dev/null || true
    if [ -f rest-server.pid ]; then kill "$(cat rest-server.pid)" 2>/dev/null || true; fi
    sudo podman rm -f sw-syslog sw-registry >/dev/null 2>&1 || true
    sudo chmod a+r serial.log 2>/dev/null || true
}
trap cleanup EXIT

SSH=(ssh -p "$SSH_PORT" -i "$WORK/id_ed25519" -o StrictHostKeyChecking=no
     -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR
     admin@127.0.0.1)
vm() { "${SSH[@]}" "$@"; }

dump() {
    echo "--- serial console (last 150 lines)"
    sudo tail -150 serial.log || true
}

wait_ssh() {
    local deadline=$((SECONDS + ${1:-600}))
    until vm true 2>/dev/null; do
        [ $SECONDS -lt $deadline ] || { dump; fail "no SSH"; }
        sleep 5
    done
}
wait_ssh 900
log "up: $(vm uname -r)"
full_audit vm fw1
verity_fs vm fw1

vm 'systemctl is-system-running --wait' || {
    vm 'systemctl --failed --no-legend'
    vm 'sudo journalctl -b -p warning --no-pager | tail -100'
}
vm 'sudo journalctl -b -u sparewall-early -u sparewalld --no-pager | tail -40'
# The disk came from an image that doesn't require fs-verity, so none of
# its objects have it: the first boot turns it on (#526).
vm 'sudo journalctl -b -u sparewall-verity-ready -o cat --no-pager'
vm 'sudo cat /var/lib/sparewall/verity.json' > verity-first.json \
    || fail "the readiness step left no status: $(vm 'systemctl status --no-pager sparewall-verity-ready' || true)"
jq -e '.state == "ready" and .enabled > 0 and .verity == .objects' verity-first.json >/dev/null \
    || fail "the first boot did not make the node ready for verified boot: $(cat verity-first.json)"

log "bootstrap mode"
vm 'sudo sparewall status'
vm 'sudo sparewall status -o json' > status.json
[ "$(jq -r .role status.json)" = bootstrap ] || fail "expected bootstrap role"
vm 'sudo nft list table inet sparewall' | grep -q anti-lockout || fail "no anti-lockout rule"
vm 'ip -br link' | grep -q '^mgmt0 ' || fail "management port not named mgmt0"
# The node name is the hostname (#109): running, static, in the journal.
[ "$(vm hostname)" = fw1 ] || fail "hostname is $(vm hostname), not fw1"
[ "$(vm 'hostnamectl hostname --static')" = fw1 ] || fail "the static hostname is not fw1"
vm 'logger -t sparewall-hostname-check here'
host=$(vm 'sudo journalctl -b -t sparewall-hostname-check -o json -n 1' | jq -r ._HOSTNAME)
[ "$host" = fw1 ] || fail "the journal records hostname $host, not fw1"

# The login banner (#83): written within seconds of a change, and shown
# by pam_motd to an interactive login.
banner() { vm 'cat /run/motd.d/50-sparewall' 2>/dev/null; }
wait_banner() { # what (a fixed string), [not]
    local deadline=$((SECONDS + 30))
    while :; do
        if [ "${2:-}" = not ]; then ! banner | grep -qF "$1" && return; else banner | grep -qF "$1" && return; fi
        [ $SECONDS -lt $deadline ] || fail "login banner: ${2:+no }'$1' expected, got: $(banner)"
        sleep 2
    done
}
wait_banner "Sparewall fw1: bootstrap, generation 0"
# Captured, then searched: grep -q stops reading at its match, and the
# tr before it (uutils on Ubuntu 26.04) then fails the pipeline (#370).
login=$(echo exit | "${SSH[@]}" -tt 2>/dev/null | tr -d '\r')
grep -q '^Sparewall fw1: bootstrap' <<<"$login" \
    || fail "an interactive login does not show the banner"
grep -q 'admin@fw1' <<<"$login" \
    || fail "the shell prompt does not show the node name"
if ! vm 'sudo podman --storage-opt=additionalimagestore=/usr/lib/bootc/storage image exists $(sed -n "s/^Image=//p" /usr/share/containers/systemd/sparewall-kea.container)'; then
    vm 'set -x; sed -n "s/^Image=//p" /usr/share/containers/systemd/sparewall-kea.container
        ls -la /usr/lib/bootc/ /sysroot/ostree/bootc/ 2>&1; sudo ls -la /usr/lib/bootc/storage/ 2>&1
        sudo podman images --all 2>&1; sudo podman --storage-opt additionalimagestore=/usr/lib/bootc/storage images 2>&1
        sudo podman info --format "{{json .Store}}" 2>&1 | head -c 2000; echo
        cat /etc/containers/storage.conf; sudo bootc status 2>&1 | head -40
        sudo journalctl -b --no-pager | grep -i bound | tail -20' || true
    fail "the bound Kea image is not visible to podman"
fi
# Rosenpass (#497): a bound image that runs, and no unit running on a
# standalone node.
vm 'sudo podman --storage-opt=additionalimagestore=/usr/lib/bootc/storage run --rm --network none $(sed -n "s/^Image=//p" /usr/share/containers/systemd/sparewall-rosenpass.container) sh -c "rosenpass --version && /usr/libexec/sparewall-rosenpass-start --check \"output-key peer A= key-file x exchanged\""' \
    || fail "the bound Rosenpass image does not run"
[ "$(vm 'systemctl is-active sparewall-rosenpass' || true)" = inactive ] \
    || fail "Rosenpass runs on a standalone node"

log "first apply, confirmed over a fresh connection"
vm 'cat > /tmp/site.yaml' < "$HERE/site.yaml"
# The port is renamed (mgmt0 -> uplink), which may cut this session.
vm 'sudo sparewall apply -f /tmp/site.yaml --confirm 180 --no-prompt' || true
sleep 5
wait_ssh 120
vm 'sudo sparewall status'
vm 'sudo sparewall confirm'
vm 'sudo sparewall status -o json' > status.json
[ "$(jq -r .sync.active status.json)" = 1 ] || fail "generation 1 not active"
[ "$(jq -r .sync.confirmed status.json)" = 1 ] || fail "generation 1 not confirmed"
[ "$(jq -r .health.level status.json)" = ok ] || fail "health not ok: $(jq -c .health status.json)"
vm 'ip -br link' | grep -q '^uplink ' || fail "port not renamed to uplink"
vm 'sudo nft list chain inet sparewall in_mgmt' | grep -q 'rule:mgmt->self:ping' || fail "policy not loaded"
wait_banner "Sparewall fw1: standalone, generation 1, health ok"

log "an unconfirmed change reverts"
vm 'sudo sparewall set "policy.mgmt->self.action=reject" --confirm 15 --no-prompt'
vm 'sudo sparewall get "policy.mgmt->self.action"' | grep -q reject || fail "change not applied"
wait_banner "generation 2 (pending confirmation)"
sleep 25
vm 'sudo sparewall get "policy.mgmt->self.action"' | grep -q drop || fail "change not reverted"
wait_banner "pending confirmation" not
vm 'sudo sparewall history'

log "a secret sealed to the TPM"
vm 'sudo systemd-analyze has-tpm2' || fail "the node cannot seal to its TPM"
printf %s 's3cret' | vm 'sudo sparewall secret set log-token'

log "the configuration survives a reboot"
# The image ships no machine ID (#196): the node made its own, and keeps it.
vm 'test ! -s /usr/etc/machine-id' || fail "the image ships a machine ID: $(vm 'cat /usr/etc/machine-id' || true)"
MACHINE_ID=$(vm 'cat /etc/machine-id')
[ -n "$MACHINE_ID" ] || fail "the node has no machine ID"
vm 'sudo systemctl reboot' || true
sleep 15
wait_ssh 600
vm 'sudo sparewall status -o json' > status.json
[ "$(jq -r .sync.active status.json)" = 1 ] || fail "generation 1 not active after reboot"
[ "$(vm 'cat /etc/machine-id')" = "$MACHINE_ID" ] || fail "the machine ID changed across a reboot"
vm 'ip -br link' | grep -q '^uplink ' || fail "port not named uplink after reboot"
# From /etc/hostname at boot, before sparewalld runs: the early unit,
# which starts before it, logs under the node name already.
host=$(vm 'sudo journalctl -b -u sparewall-early -o json | head -1' | jq -r ._HOSTNAME)
[ "$host" = fw1 ] || fail "sparewall-early logged under hostname $host, not fw1"
# udev names the port at coldplug; sparewalld should not have to.
if vm 'sudo journalctl -b -u sparewalld --no-pager' | grep -q 'renaming interface'; then
    fail "the port was renamed late, by sparewalld, not at coldplug"
fi
[ "$(jq -r .health.level status.json)" = ok ] || fail "health not ok after reboot: $(jq -c .health status.json)"
# The first boot found /sysroot labelled (or labelled it) and stamped
# the deployment; this boot of the same deployment skips the walk (#172).
vm 'sudo journalctl -b -u sparewall-label-sysroot --no-pager' > label-sysroot.txt || true
grep -q 'was scanned on an earlier boot' label-sysroot.txt \
    || fail "sparewall-label-sysroot walked /sysroot again on a second boot: $(cat label-sysroot.txt; vm 'sudo cat /var/lib/sparewall/sysroot-labelled' || true)"
# Nor is there anything left to make ready (#526).
vm 'sudo cat /var/lib/sparewall/verity.json' | jq -e '.state == "ready" and .enabled == 0' >/dev/null \
    || fail "the readiness step changed objects on a second boot: $(vm 'sudo cat /var/lib/sparewall/verity.json' || true)"

log "metrics, with host metrics from node_exporter"
token=$(vm 'sudo sparewall token create ci-monitor --role monitor -q')
# node_exporter may still be starting after the reboot above.
deadline=$((SECONDS + 60))
while :; do
    vm "curl -sfk -H 'Authorization: Bearer $token' https://localhost/metrics" > metrics.txt \
        || fail "/metrics refused a monitor token"
    grep -q '^node_network_receive_bytes_total{device="uplink"}' metrics.txt && break
    [ $SECONDS -lt $deadline ] || break
    sleep 3
done
grep -q '^sparewall_generation' metrics.txt || fail "no coordinator metrics: $(head -5 metrics.txt)"
grep -q '^node_network_receive_bytes_total{device="uplink"}' metrics.txt || {
    vm 'systemctl status prometheus-node-exporter.service --no-pager' || true
    fail "no node_exporter metrics for the uplink: $(grep -c '^node_' metrics.txt) node_ samples"
}
vm 'curl -sk https://localhost/metrics' | grep -q '^node_' && fail "/metrics without a token leaked host metrics"

log "the HTTPS port agrees a post-quantum key exchange (#496)"
# What the handshake agreed, as openssl reports it, from a client
# offering only the groups given; openssl's whole output if it agreed none.
https_group() {
    local out
    out=$(vm "openssl s_client -connect localhost:443 -servername localhost $* </dev/null 2>&1" || true)
    sed -nE 's/^(Negotiated TLS1.3 group|Peer Temp Key|Server Temp Key): ([^,]*).*/\2/p' <<<"$out" | head -1 | grep . \
        || { echo "none:"; tail -15 <<<"$out"; }
}
expect_group() { # want openssl-options...
    local want=$1 got; shift
    got=$(https_group "$@")
    [ "$got" = "$want" ] || fail "openssl s_client $* agreed $got, not $want"
}
expect_group X25519MLKEM768 -groups X25519MLKEM768
expect_group X25519MLKEM768 -groups X25519MLKEM768:X25519
expect_group X25519 -groups X25519
# In TLS 1.2 the groups also limit the curve of an ECDSA certificate:
# the node's is P-256.
expect_group X25519 -groups X25519:P-256 -tls1_2

log "the OS's own key exchange is post-quantum (#499)"
# Fedora's crypto policy decides it for sshd, OpenSSL and GnuTLS: on the
# host, and in each provider image, which carries its own (cat as the
# entrypoint: lego's is lego).
policy=$(vm 'cat /etc/crypto-policies/state/current')
[ "$policy" = DEFAULT ] || fail "the host's crypto policy is $policy, not DEFAULT"
# -C: the node's sshd_config has Match blocks, which -T alone refuses.
sshd_t=$(vm 'sudo /usr/sbin/sshd -T -C user=admin,host=localhost,addr=127.0.0.1' 2>&1) || fail "sshd -T: $sshd_t"
# OpenSSH 10.6 prints the keyword as KexAlgorithms; earlier ones in lower case.
kex=$(sed -nE 's/^[Kk]ex[Aa]lgorithms //p' <<<"$sshd_t")
[ "${kex%%,*}" = mlkem768x25519-sha256 ] || fail "sshd's first key exchange is not mlkem768x25519-sha256: $kex"
for f in $(vm 'ls /usr/share/containers/systemd/sparewall-*.container /usr/share/containers/systemd/sparewall-*.image'); do
    img=$(vm "sed -n 's/^Image=//p' $f")
    p=$(vm "sudo podman --storage-opt=additionalimagestore=/usr/lib/bootc/storage run --rm --network none --entrypoint cat $img /etc/crypto-policies/state/current") \
        || fail "cannot read the crypto policy of $img"
    [ "$p" = DEFAULT ] || fail "$img's crypto policy is $p, not DEFAULT"
done
pq_check() { vm 'sudo sparewall status -o json' | jq -c '.health.checks[] | select(.name == "crypto-policy")'; }
pq_check | jq -e '.level == "ok"' >/dev/null || fail "the crypto-policy check is not ok: $(pq_check)"
# Unbound's own TLS client, from its image, forwarding over TLS to a
# server on the node that agrees X25519MLKEM768 and nothing else: CI has
# no outside forwarder to try.
vm 'rm -rf /tmp/dotpq && mkdir /tmp/dotpq && cd /tmp/dotpq &&
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout k.pem -out c.pem \
        -days 1 -subj /CN=dot.test -addext subjectAltName=DNS:dot.test 2>/dev/null &&
    printf "%s\n" server: "  interface: 127.0.0.1@5399" "  do-daemonize: no" "  username: \"\"" \
        "  chroot: \"\"" "  directory: \"\"" "  pidfile: \"\"" "  use-syslog: no" \
        "  do-not-query-localhost: no" "  module-config: iterator" "  tls-cert-bundle: /w/c.pem" \
        forward-zone: "  name: ." "  forward-tls-upstream: yes" "  forward-addr: 127.0.0.1@8853#dot.test" > u.conf'
# One server for each client, each to its first connection, as units of
# their own: a process left behind by an SSH session did not outlive it.
# -rev, which ignores stdin: on its stdin's end (/dev/null) s_server
# drops a connection mid-handshake. Their output goes to the journal.
for port in 8853 8854; do
    vm "sudo systemd-run --quiet --collect --unit=sw-dotpq-$port -p RuntimeMaxSec=120 -p WorkingDirectory=/tmp/dotpq \
        openssl s_server -accept 127.0.0.1:$port -cert c.pem -key k.pem -tls1_3 -groups X25519MLKEM768 -naccept 1 -rev"
done
# The host's own OpenSSL, with the groups its policy configures (where a
# `?` group would be skipped if this OpenSSL lacked it), gets through.
deadline=$((SECONDS + 10))
until vm 'openssl s_client -connect 127.0.0.1:8854 -servername dot.test </dev/null 2>&1' > dotpq-client.log \
    && grep -qE "^(Negotiated TLS1.3 group|Peer Temp Key|Server Temp Key): X25519MLKEM768" dotpq-client.log; do
    [ $SECONDS -lt $deadline ] || { tail -15 dotpq-client.log; fail "the host's OpenSSL, under its crypto policy, did not agree X25519MLKEM768"; }
    sleep 1
done
unbound_img=$(vm "sed -n 's/^Image=//p' /usr/share/containers/systemd/sparewall-unbound.container")
vm "sudo podman --storage-opt=additionalimagestore=/usr/lib/bootc/storage run -d --rm --name sw-dotpq \
    --network host -v /tmp/dotpq:/w:Z $unbound_img unbound -d -c /w/u.conf" >/dev/null
deadline=$((SECONDS + 30))
# The server agrees nothing else, so a handshake at all is the proof;
# openssl's label for the group has varied between versions.
until grep -qE "^(Negotiated TLS1.3 group|Peer Temp Key|Server Temp Key): X25519MLKEM768" \
    <<<"$(vm 'sudo journalctl -u sw-dotpq-8853 -o cat')"; do
    [ $SECONDS -lt $deadline ] || {
        vm 'sudo journalctl -u sw-dotpq-8853 -o cat --no-pager | cut -c1-200; sudo podman logs sw-dotpq 2>&1 | tail -20' || true
        fail "Unbound's TLS client did not agree X25519MLKEM768"
    }
    vm 'dig +time=2 +tries=1 @127.0.0.1 -p 5399 dot-pq.example. A' >/dev/null 2>&1 || true
    sleep 1
done
vm 'sudo podman rm -f sw-dotpq >/dev/null; sudo systemctl stop sw-dotpq-8853 sw-dotpq-8854 2>/dev/null; sudo rm -rf /tmp/dotpq'

log "live firewall drift fails readiness (issue #5)"
ready() { vm 'curl -sk -o /dev/null -w "%{http_code}" https://localhost/readyz'; }
[ "$(ready)" = 200 ] || fail "/readyz is $(ready) before the drift"
# Rules removed outside Sparewall, the chain kept (anti-lockout keeps SSH).
vm 'sudo nft flush chain inet sparewall in_mgmt'
[ "$(ready)" = 503 ] || fail "/readyz is $(ready) with the mgmt rules flushed"
vm 'sudo sparewall health --verbose' | tee drift.txt || true
grep -q 'rules in_mgmt' drift.txt || fail "health does not name the drifted chain"
vm 'sudo systemctl restart sparewalld'
deadline=$((SECONDS + 60))
until [ "$(ready)" = 200 ]; do
    [ $SECONDS -lt $deadline ] || fail "/readyz did not recover after restarting sparewalld"
    sleep 3
done

run_conformance

log "the admin console password (#89)"
admin_hash() { vm 'sudo getent shadow admin' | cut -d: -f2; }
takes_password() { # hash password
    H="$1" P="$2" perl -e 'exit(crypt($ENV{P}, $ENV{H}) eq $ENV{H} ? 0 : 1)'
}
printf 'console only\n' | vm 'sudo sparewall passwd'
takes_password "$(admin_hash)" 'console only' || fail "the admin password is not set"
! takes_password "$(admin_hash)" 'something else' || fail "the admin password takes anything"
ssh_password() {
    sshpass -p 'console only' ssh -p "$SSH_PORT" -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o PubkeyAuthentication=no -o ConnectTimeout=5 \
        admin@127.0.0.1 true 2>/dev/null
}
# Not over SSH: the password is for the console.
! ssh_password || fail "SSH took the admin password"
# Unless the document opts in. sshd is reloaded; a key login shows it is
# listening again before the password is tried.
vm 'sudo sparewall set management.ssh.password=true --confirm 0'
wait_ssh 60
ssh_password || fail "SSH refused the admin password after management.ssh.password=true"
vm 'sudo sparewall set management.ssh.password=false --confirm 0'
wait_ssh 60
! ssh_password || fail "SSH still takes the admin password after opting out"
vm 'sudo systemctl restart sparewalld'
takes_password "$(admin_hash)" 'console only' || fail "the admin password changed on restart"

log "API tokens on the restricted socket"
# admin (not root) with a token: the token's role, not sudo, decides.
VIEWER=$(vm 'sudo sparewall token create ci-viewer --role viewer -q')
OPERATOR=$(vm 'sudo sparewall token create ci-operator --role operator -q')
vm "SPAREWALL_TOKEN=$VIEWER sparewall status" >/dev/null || fail "a viewer token cannot read status"
rc=0; vm "SPAREWALL_TOKEN=$VIEWER sparewall set management.ssh.password=true --confirm 0" || rc=$?
[ "$rc" = 6 ] || fail "a viewer token changed the configuration (exit $rc)"
vm "SPAREWALL_TOKEN=$OPERATOR sparewall set management.ssh.password=true --confirm 0" \
    || fail "an operator token cannot change the configuration"
wait_ssh 60
vm 'sudo sparewall history -o json' | grep -q '"author": *"token ci-operator"' \
    || fail "the change is not recorded with its token"
vm 'sudo sparewall set management.ssh.password=false --confirm 0'
wait_ssh 60
rc=0; vm "SPAREWALL_TOKEN=$OPERATOR sparewall token list" || rc=$?
[ "$rc" = 6 ] || fail "an operator token listed tokens (exit $rc)"
vm 'sudo sparewall token revoke ci-operator'
rc=0; vm "SPAREWALL_TOKEN=$OPERATOR sparewall status" || rc=$?
[ "$rc" = 6 ] || fail "a revoked token still works (exit $rc)"
vm 'sudo sparewall token revoke ci-viewer'

log "the web UI and HTTP API (management.web)"
# sparewalld keeps HTTPS and passes all but the health endpoints to
# sparewall-httpd, which runs only while the document asks for it.
status() { vm "curl -sk -o /dev/null -w '%{http_code}' $*"; }
web_up() { # want: active or inactive
    local deadline=$((SECONDS + 60))
    until [ "$(vm 'systemctl is-active sparewall-httpd' || true)" = "$1" ]; do
        [ $SECONDS -lt $deadline ] || fail "sparewall-httpd is not $1"
        sleep 2
    done
}
[ "$(status https://localhost/openapi.json)" = 404 ] || fail "the HTTP API answers before management.web"
vm 'sudo sparewall set management.web=true --confirm 0'
web_up active
vm 'ps -eo label,comm' | grep -q 'sparewall_httpd_t.*sparewall-httpd' \
    || fail "sparewall-httpd does not run in sparewall_httpd_t"
vm 'curl -sfk https://localhost/openapi.json' | jq -e '.paths["/call/org.sparewall.Firewall.Status"]' >/dev/null \
    || fail "no OpenAPI description at /openapi.json"
[ "$(status https://localhost/readyz)" = 200 ] || fail "/readyz is not the coordinator's with management.web"
# A call through the gateway to the coordinator, so the SELinux report
# covers what sparewall-httpd does for one.
viewer=$(vm 'sudo sparewall token create ci-viewer --role viewer -q')
vm "curl -sfk -X POST -H 'Authorization: Bearer $viewer' -H 'Content-Type: application/json' -d '{}' https://localhost/call/org.sparewall.Firewall.Status" \
    | jq -e '.health.level' >/dev/null || fail "the HTTP API does not answer a viewer's Status"
# The UI's page, and its assets, under the gateway's labels.
vm 'curl -sfk https://localhost/' | grep -q '<app-root' || fail "no web UI at /"
vm 'curl -sfk https://localhost/history' | grep -q '<app-root' || fail "the UI's routes do not lead to its page"
main_js=$(vm 'curl -sfk https://localhost/' | grep -o 'main-[A-Za-z0-9]*\.js' | head -1)
[ "$(status "https://localhost/$main_js")" = 200 ] || fail "the UI's script $main_js is not served"
# Searched on the node: grep -q stops reading at the first match, and here
# pipefail would count the SSH session it cut short as a failure.
vm "curl -sfk https://localhost/licenses.txt | grep -q 'SIL OPEN FONT LICENSE'" \
    || fail "the UI does not serve its third-party licenses"
vm 'ls -Zd /usr/share/sparewall/ui' | grep -q sparewall_httpd_content_t \
    || fail "the UI's files are not labelled sparewall_httpd_content_t"
WEB=$(vm 'sudo sparewall token create ci-web --role viewer -q')
vm "curl -sfk -X POST -H 'Authorization: Bearer $WEB' https://localhost/call/org.sparewall.Firewall.Status" \
    | jq -e '.role' >/dev/null || fail "a viewer token cannot call Status over HTTPS"
[ "$(status -X POST -H "'Authorization: Bearer $WEB'" https://localhost/call/org.sparewall.Auth.ListUsers)" = 403 ] \
    || fail "a viewer token listed users over HTTPS"
# The UI's upgrade button calls Upgrade.Start (#191): admins only. An
# admin reaches the upgrade itself, here with an image that cannot be
# fetched, so it stops at staging and nothing reboots.
[ "$(status -X POST -H "'Authorization: Bearer $WEB'" -H "'Content-Type: application/json'" -d "'{}'" \
    https://localhost/call/org.sparewall.Upgrade.Start)" = 403 ] \
    || fail "a viewer token could start an upgrade over HTTPS"
ADMIN=$(vm 'sudo sparewall token create ci-upgrade --role admin -q')
boot_id=$(vm 'cat /proc/sys/kernel/random/boot_id')
vm "curl -sfk -X POST -H 'Authorization: Bearer $ADMIN' -H 'Content-Type: application/json' \
    -d '{\"image\": \"localhost:1/sparewall:none\"}' https://localhost/call/org.sparewall.Upgrade.Start" \
    | jq -e '.plan | length > 0' >/dev/null || fail "an admin token cannot start an upgrade over HTTPS"
# The upgrade's steps are in the journal, the step a field of its own.
deadline=$((SECONDS + 180))
until vm 'sudo journalctl -b -u sparewalld F_STEP=failed -o cat --no-pager | grep -q .'; do
    [ $SECONDS -lt $deadline ] || fail "the upgrade to an unreachable image did not stop: \
$(vm 'sudo journalctl -b -u sparewalld -o verbose --no-pager | grep F_DETAIL | tail -5')"
    sleep 3
done
sleep 10
[ "$(vm 'cat /proc/sys/kernel/random/boot_id')" = "$boot_id" ] || fail "a failed upgrade rebooted the node"
# The same entries through the API's logs (#261), its fields included:
# a viewer over HTTPS, and the CLI.
vm "curl -sfk -X POST -H 'Authorization: Bearer $WEB' -H 'Content-Type: application/json' \
    -d '{\"units\": [\"sparewalld\"], \"limit\": 500}' https://localhost/call/org.sparewall.Diagnostics.Logs" \
    | jq -e '[.entries[] | select(.fields.F_STEP == "failed")] | length > 0' >/dev/null \
    || fail "a viewer's Diagnostics.Logs does not show the upgrade's failed step"
vm 'sudo sparewall logs -u sparewalld -n 500' | grep -q 'F_STEP=failed' \
    || fail "sparewall logs does not show the upgrade's failed step"
vm 'sudo sparewall logs -u selinux -n 5 -o json' | jq -e 'type == "array"' >/dev/null \
    || fail "sparewall logs cannot read the coordinator's denials"
if vm 'sudo sparewall logs -u sshd -n 1' >/dev/null 2>&1; then
    fail "sparewall logs read a unit outside Sparewall's"
fi
# Following: a token created meanwhile is logged by sparewalld.
vm "timeout 20 curl -sNk -X POST -H 'Authorization: Bearer $WEB' -H 'Content-Type: application/json' \
    -d '{\"units\": [\"sparewalld\"]}' 'https://localhost/call/org.sparewall.Diagnostics.FollowLogs?more=true' \
    > /tmp/follow.out 2>&1 &"
sleep 5
vm 'sudo sparewall token create ci-follow --role monitor -q' >/dev/null
deadline=$((SECONDS + 15))
until vm 'grep -q "created API token" /tmp/follow.out'; do
    [ $SECONDS -lt $deadline ] || fail "following the logs did not show a new entry: $(vm 'cat /tmp/follow.out')"
    sleep 1
done
vm 'sudo sparewall token revoke ci-follow; rm -f /tmp/follow.out'
vm 'sudo sparewall token revoke ci-upgrade'
vm 'sudo sparewall token revoke ci-web'
[ "$(status -X POST -H "'Authorization: Bearer $WEB'" https://localhost/call/org.sparewall.Firewall.Status)" = 401 ] \
    || fail "a revoked token still works over HTTPS"
# A browser: the admin's password, then the session cookie with the
# custom header.
vm "curl -sk -c /tmp/jar -o /dev/null -w '%{http_code}' -X POST -H 'X-Sparewall-Request: 1' \
    -d '{\"user\": \"admin\", \"password\": \"console only\"}' \
    https://localhost/call/org.sparewall.Auth.Login" | grep -qx 200 || fail "the admin cannot log in over HTTPS"
vm "curl -sfk -b /tmp/jar -X POST -H 'X-Sparewall-Request: 1' https://localhost/call/org.sparewall.Auth.ListUsers" \
    | jq -e '.users' >/dev/null || fail "the admin's session cannot list users"
vm 'rm -f /tmp/jar'
# A restart of the coordinator restarts the gateway during its own start,
# which must not wait for it (#164): sparewalld's start times out at 45s.
vm 'sudo timeout 40 systemctl restart sparewalld' \
    || fail "sparewalld did not finish starting with sparewall-httpd running (#164)"
web_up active
[ "$(status https://localhost/openapi.json)" = 200 ] || fail "the HTTP API is not back after restarting sparewalld"
# Restarts are awaited at startup, so health finds every provider active.
vm 'sudo sparewall health --verbose' > restart-health.txt || true
grep -qE '^  services +ok ' restart-health.txt \
    || fail "services not ok right after restarting sparewalld: $(cat restart-health.txt)"
vm 'sudo sparewall set management.web=false --confirm 0'
web_up inactive
[ "$(status https://localhost/openapi.json)" = 404 ] || fail "the HTTP API still answers after management.web=false"

log "a local Prometheus (metrics.mode: local, #145)"
# Each node keeps its own history: Prometheus, in its container, scrapes
# the coordinator over loopback and listens there only. The API queries it
# for a monitor token, here over HTTPS through the gateway.
# Its volume is new here, as on a fresh install.
! vm 'sudo podman volume exists sparewall-prometheus-data' || fail "the history volume exists before local mode"
vm 'sudo sparewall set management.web=true metrics.mode=local metrics.retention=2d --confirm 0' >/dev/null
web_up active
deadline=$((SECONDS + 120))
until [ "$(vm 'systemctl is-active sparewall-prometheus' || true)" = active ]; do
    [ $SECONDS -lt $deadline ] || {
        vm 'systemctl status --no-pager sparewall-prometheus; sudo journalctl -b -u sparewall-prometheus --no-pager | tail -30' || true
        fail "sparewall-prometheus is not running"
    }
    sleep 3
done
# By number: the node names 65534 nfsnobody, and node_exporter runs as
# a user named prometheus.
vm 'ps -eo uid,label,comm' | grep -E '^ *65534 +system_u:system_r:container_t:.* prometheus$' >/dev/null \
    || fail "Prometheus does not run as 65534 in container_t: $(vm 'ps -eo uid,label,comm' | grep prometheus)"
[ "$(vm 'sudo stat -c %u:%g /var/lib/containers/storage/volumes/sparewall-prometheus-data/_data')" = 65534:65534 ] \
    || fail "the history volume is not the user Prometheus runs as"
# Its logs and unbound's reach the journal as the unit's own output, at
# info: a container's stderr through podman's journald driver is all at
# err (#338).
for u in sparewall-prometheus sparewall-unbound; do
    vm "sudo journalctl -b -u $u -p err -o cat --no-pager" > errs.txt
    if grep -qiE 'level=info| info: ' errs.txt; then
        fail "$u logs ordinary messages as errors: $(grep -iE 'level=info| info: ' errs.txt | head -3)"
    fi
done
# Nothing new on the network: Prometheus answers loopback only.
vm 'sudo ss -Htlnp' > listen.txt
grep prometheus listen.txt | grep -v ' 127\.0\.0\.1:9090 ' && fail "Prometheus listens beyond loopback"
grep -q ' 127\.0\.0\.1:9090 .*prometheus' listen.txt || fail "Prometheus is not on 127.0.0.1:9090: $(cat listen.txt)"
runtime() { vm 'curl -sf http://127.0.0.1:9090/api/v1/status/runtimeinfo' | jq -r .data.storageRetention; }
[ "$(runtime)" = "2d or 1GiB" ] || fail "Prometheus keeps $(runtime), not 2d or 1GiB"
MON=$(vm 'sudo sparewall token create ci-history --role monitor -q')
query() { # method, parameters (JSON): the reply, failing on an error
    vm "curl -sk -X POST -H 'Authorization: Bearer $MON' -H 'Content-Type: application/json' \
        -d '$2' https://localhost/call/org.sparewall.Metrics.$1"
}
deadline=$((SECONDS + 120))
until query Query '{"query": "up{job=\"sparewall\"} == 1"}' > history.json \
    && jq -e '.result[0].metric.instance == "fw1"' history.json >/dev/null; do
    [ $SECONDS -lt $deadline ] || {
        vm 'sudo journalctl -b -u sparewall-prometheus --no-pager | tail -20' || true
        fail "Prometheus did not scrape the coordinator: $(cat history.json)"
    }
    sleep 5
done
# The coordinator's series, and node_exporter's through it, over a range.
# Up to a little past now: the first scrape may be later than the
# whole second the range would otherwise end on.
history() {
    local now
    now=$(vm 'date +%s')
    query QueryRange "{\"query\": \"sparewall_generation\", \"start\": \"$((now - 300))\", \"end\": \"$((now + 30))\", \"step\": \"15s\"}" > history.json
    jq -e '.result_type == "matrix" and (.result[0].values | length) > 0' history.json >/dev/null
}
deadline=$((SECONDS + 60))
until history; do
    [ $SECONDS -lt $deadline ] || fail "no history of the coordinator's metrics: $(cat history.json)"
    sleep 5
done
# The CLI (#266): now, and over a range.
vm "sudo sparewall metrics query 'up{job=\"sparewall\"}' -o json" | jq -e '.result_type == "vector" and (.result | length) > 0' >/dev/null \
    || fail "sparewall metrics query finds no up series"
vm "sudo sparewall metrics query sparewall_generation --range 5m" | grep -q '^{' \
    || fail "sparewall metrics query --range shows no series"
query Query '{"query": "node_network_receive_bytes_total{device=\"uplink\"}"}' > history.json
jq -e '.result | length == 1' history.json >/dev/null || fail "no host metrics in the history: $(cat history.json)"
[ "$(status -X POST -H "'Authorization: Bearer $MON'" -H "'Content-Type: application/json'" \
    -d "'{\"query\": \"up{\"}'" https://localhost/call/org.sparewall.Metrics.Query)" = 422 ] \
    || fail "a query that does not parse is not refused as invalid"
# /metrics needs no token over loopback only: not from the node's own
# address on the management network.
mgmt=$(vm 'ip -4 -o route get 10.0.2.2' | grep -oE 'src [0-9.]+' | cut -d' ' -f2)
[ "$(status "https://$mgmt/metrics")" = 403 ] || fail "/metrics answers $mgmt without a token in local mode"
# Retention changes reload it, keeping what it has.
started=$(vm 'sudo podman --storage-opt=additionalimagestore=/usr/lib/bootc/storage inspect -f "{{.State.StartedAt}}" sparewall-prometheus')
vm 'sudo sparewall set metrics.retention=3d metrics.retention_size=256MB --confirm 0' >/dev/null
deadline=$((SECONDS + 30))
until [ "$(runtime)" = "3d or 256MiB" ]; do
    [ $SECONDS -lt $deadline ] || fail "Prometheus keeps $(runtime) after the change, not 3d or 256MiB"
    sleep 2
done
[ "$(vm 'sudo podman --storage-opt=additionalimagestore=/usr/lib/bootc/storage inspect -f "{{.State.StartedAt}}" sparewall-prometheus')" = "$started" ] \
    || fail "Prometheus restarted for a retention change, rather than reloading"
# Down, it degrades health (a management service), never fails it.
vm 'sudo systemctl stop sparewall-prometheus'
vm 'sudo sparewall health -v -o json' > health.json || true
jq -e '.level == "degraded" and any(.checks[]; .name == "services" and .level == "degraded")' health.json >/dev/null \
    || fail "health with Prometheus down is not degraded: $(jq -c . health.json)"
[ "$(status -X POST -H "'Authorization: Bearer $MON'" -H "'Content-Type: application/json'" \
    -d "'{\"query\": \"up\"}'" https://localhost/call/org.sparewall.Metrics.Query)" = 503 ] \
    || fail "a query with Prometheus down is not answered as unavailable"
vm 'sudo systemctl start sparewall-prometheus'
deadline=$((SECONDS + 60))
until vm 'curl -sf http://127.0.0.1:9090/-/ready' >/dev/null; do
    [ $SECONDS -lt $deadline ] || fail "Prometheus is not back after a start"
    sleep 2
done
# Back to external: it stops, and the API says there is no history.
vm 'sudo sparewall set metrics.mode=external --confirm 0' >/dev/null
deadline=$((SECONDS + 60))
until [ "$(vm 'systemctl is-active sparewall-prometheus' || true)" = inactive ]; do
    [ $SECONDS -lt $deadline ] || fail "sparewall-prometheus still runs with metrics.mode: external"
    sleep 2
done
[ "$(status -X POST -H "'Authorization: Bearer $MON'" -H "'Content-Type: application/json'" \
    -d "'{\"query\": \"up\"}'" https://localhost/call/org.sparewall.Metrics.Query)" = 400 ] \
    || fail "a query without the local Prometheus is not refused"
vm 'sudo sparewall unset metrics --confirm 0' >/dev/null
vm 'sudo sparewall set management.web=false --confirm 0' >/dev/null
web_up inactive
vm 'sudo sparewall token revoke ci-history'

log "forwarding to a syslog collector (#147)"
# The collector is rsyslog from the image under test, on this host, which
# the node reaches as 10.0.2.2: UDP and TCP on 1514, TLS on 6514, and
# RELP over TLS on 2514, which takes only the client certificate "fw1".
# Each message is kept as it arrived on the wire, after the input's name.
SL=$WORK/syslog
mkdir -p "$SL/w"
(
    cd "$SL"
    openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 2 -subj /CN=ci-log-ca 2>/dev/null
    openssl req -newkey rsa:2048 -nodes -keyout srv.key -out srv.csr -subj /CN=10.0.2.2 2>/dev/null
    printf 'subjectAltName=DNS:10.0.2.2,IP:10.0.2.2\n' > srv.ext
    openssl x509 -req -in srv.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out srv.pem -days 2 -extfile srv.ext 2>/dev/null
    openssl req -newkey rsa:2048 -nodes -keyout cl.key -out cl.csr -subj /CN=fw1 2>/dev/null
    openssl x509 -req -in cl.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out cl.pem -days 2 2>/dev/null
)
cat > "$SL/coll.conf" <<'CONF'
global(workDirectory="/s/w" DefaultNetstreamDriverCAFile="/s/ca.pem"
       DefaultNetstreamDriverCertFile="/s/srv.pem" DefaultNetstreamDriverKeyFile="/s/srv.key")
module(load="imudp")
input(type="imudp" port="1514")
module(load="imtcp")
input(type="imtcp" port="1514")
input(type="imtcp" port="6514" StreamDriver.Name="gtls" StreamDriver.Mode="1" StreamDriver.AuthMode="anon")
module(load="imrelp")
input(type="imrelp" port="2514" tls="on" tls.caCert="/s/ca.pem" tls.myCert="/s/srv.pem"
      tls.myPrivKey="/s/srv.key" tls.authMode="name" tls.permittedPeer=["fw1"])
template(name="raw" type="string" string="%inputname% %rawmsg%\n")
action(type="omfile" file="/s/got.log" template="raw")
CONF
sudo podman run -d --name sw-syslog --network host -v "$SL:/s:Z" \
    --entrypoint /usr/sbin/rsyslogd "$IMAGE" -n -f /s/coll.conf >/dev/null
forward() { # logging.remote to merge, as JSON (null removes a key)
    jq -n --argjson r "$1" '{logging: {remote: $r}}' | vm 'cat > /tmp/log.json'
    vm 'sudo sparewall merge -f /tmp/log.json --confirm 0' >/dev/null
}
arrives() { # what (for messages), the collector input that must receive it
    local tag="ci-$RANDOM-$RANDOM" deadline=$((SECONDS + 120)) line=
    while [ -z "$line" ]; do
        if [ $SECONDS -ge $deadline ]; then
            vm 'systemctl status --no-pager rsyslog; sudo journalctl -b -u rsyslog --no-pager | tail -20' || true
            sudo podman logs --tail 20 sw-syslog || true
            fail "nothing arrived over $1"
        fi
        vm "logger -t sparewall-ci $tag"
        sleep 5
        # Captured, then searched: grep -q would cut the pipe short.
        line=$(sudo cat "$SL/got.log" 2>/dev/null | grep -F "$tag" | head -n 1 || true)
    done
    echo "$line"
    [ "${line%% *}" = "$2" ] || fail "$1 arrived through ${line%% *}, not $2"
    # RFC 5424, from the node by name.
    grep -qE "^$2 <[0-9]+>1 [0-9T:.+-]+ fw1 sparewall-ci [0-9-]+ - - $tag\$" <<<"$line" \
        || fail "$1: not RFC 5424 from fw1: $line"
}
forward '{"provider": "syslog", "destination": "10.0.2.2:1514"}'
arrives udp imudp
forward '{"protocol": "tcp"}'
arrives tcp imtcp
forward "$(jq -n --rawfile ca "$SL/ca.pem" '{destination: "10.0.2.2:6514", tls: true, ca: $ca}')"
arrives "tcp with TLS" imtcp
# RELP over TLS needs the client certificate: refused without it, then
# referenced before it is set (health says so), then set.
! forward '{"destination": "10.0.2.2:2514", "protocol": "relp"}' 2>/dev/null \
    || fail "RELP over TLS was accepted without a client certificate"
forward '{"destination": "10.0.2.2:2514", "protocol": "relp", "certificate": "secret:log-client"}'
vm 'sudo sparewall health -v -o json' \
    | jq -e '.checks[] | select(.name == "log-forwarding" and .level == "degraded")' >/dev/null \
    || fail "health does not say the client certificate is missing"
cat "$SL/cl.key" "$SL/cl.pem" | vm 'sudo sparewall secret set log-client'
arrives "RELP with TLS" imrelp
vm 'sudo sparewall health -v -o json' \
    | jq -e '[.checks[] | select(.name == "log-forwarding")] == []' >/dev/null \
    || fail "health still flags the client certificate"
[ "$(vm 'sudo stat -c %a /run/sparewall/secrets/syslog-client.key')" = 600 ] \
    || fail "the client key is not root's alone"
selinux_report vm fw1
# Back to journal-upload: rsyslog stops, and the client key goes.
forward '{"provider": "journal-upload", "destination": "http://10.0.2.2:19532", "protocol": null, "tls": null, "ca": null, "certificate": null}'
[ "$(vm 'systemctl is-active rsyslog' || true)" = inactive ] \
    || fail "rsyslog still runs after switching to journal-upload"
vm 'sudo test ! -e /run/sparewall/secrets/syslog-client.key' || fail "the client key outlived its use"
vm 'sudo sparewall unset logging --confirm 0' >/dev/null
# The backup below counts the secrets it restores.
vm 'sudo sparewall secret delete log-client' >/dev/null
sudo podman rm -f sw-syslog >/dev/null

log "backup to a restic REST server"
start_rest_server
REPO=rest:http://10.0.2.2:8000/fw1
PASSWORD="ci backup password"
vm "printf %s '$PASSWORD' | sudo sparewall secret set backup-password"
vm "sudo sparewall set backup.enabled=true backup.repository=$REPO 'backup.schedule=*:0/15' --confirm 0"
vm 'sudo sparewall backup' 2>&1 | tee backup.txt
grep -q snapshot backup.txt || fail "the bundle was not sent to the repository"
grep -q 'no cluster secrets' backup.txt && fail "the bundle left out the secrets"
# The operator's copy of the password opens the newest bundle; a wrong one
# does not.
vm "printf %s '$PASSWORD' | sudo sparewall backup --check-password" \
    || fail "the backup password does not open the newest bundle"
! vm "printf %s 'not it' | sudo sparewall backup --check-password" \
    || fail "a wrong backup password opened the newest bundle"
# Each of those ran Argon2id's 19 MiB block; with the unit's fixed mmap
# threshold, none of it stays in the daemon (#298).
vm 'sudo sh -c "tr \"\\0\" \"\\n\" < /proc/\$(pidof sparewalld)/environ"' | grep -qx 'GLIBC_TUNABLES=glibc.malloc.mmap_threshold=[0-9]*' \
    || fail "sparewalld runs without its fixed mmap threshold"
vm 'grep -E "^(RssAnon|Threads):" /proc/$(pidof sparewalld)/status'
# The bundle carries the secrets decrypted: log-token, sealed before the
# reboot, was unsealed by the coordinator.
deadline=$((SECONDS + 120))
until vm 'systemctl list-timers --all --no-legend sparewall-backup.timer' | grep -q sparewall-backup; do
    [ $SECONDS -lt $deadline ] || fail "no backup timer"
    sleep 5
done
vm 'systemctl list-timers --all --no-legend sparewall-backup.timer'
vm 'sudo sparewall status -o json' > before.json
vm 'sudo sparewall secret list -o json' > secrets-before.json
vm 'sudo sparewall token list -o json' > tokens-before.json
vm 'sudo sparewall export' > export-before.yaml

log "restore drill: the node is lost and reinstalled"
sudo kill "$(sudo cat qemu.pid)"
sleep 2
cp output/qcow2/disk.qcow2 vm.qcow2
start_vm
wait_ssh 900
full_audit vm fw1
vm 'systemctl is-system-running --wait' || true
vm 'sudo sparewall status -o json' > status.json
[ "$(jq -r .role status.json)" = bootstrap ] || fail "the reinstalled node is not in bootstrap mode"
vm 'sudo systemctl stop sparewalld.socket sparewalld.service'
vm "printf '%s\n' '$PASSWORD' > /tmp/pw"
vm "sudo sparewall restore --repository $REPO --password-file /tmp/pw" 2>&1 | tee restore.txt
# Every cluster secret: the backup password, the admin's, log-token, and
# each API token's record (#398), so tokens survive a reinstall.
want=$(jq '[.[] | select(.class == "cluster")] | length' secrets-before.json)
grep -q "$want secrets" restore.txt || fail "the secrets were not restored (want $want): $(cat restore.txt)"
vm 'sudo test -s /var/lib/containers/storage/volumes/sparewall-kea-leases/_data/kea-leases4.csv' \
    || fail "the DHCP leases were not restored"
vm 'sudo systemctl start sparewalld.socket sparewalld.service' || true
sleep 5
wait_ssh 120
vm 'sudo sparewall status -o json' > status.json
[ "$(jq -r .sync.active status.json)" = "$(jq -r .sync.active before.json)" ] \
    || fail "restored generation $(jq -r .sync.active status.json), not $(jq -r .sync.active before.json)"
vm 'sudo sparewall export' > export-after.yaml
diff -u export-before.yaml export-after.yaml || fail "the restored document differs"
vm 'sudo sparewall secret list -o json' > secrets-after.json
[ "$(jq -c '[.[].name]' secrets-after.json)" = "$(jq -c '[.[].name]' secrets-before.json)" ] \
    || fail "secrets differ: $(jq -c '[.[].name]' secrets-after.json)"
# The API tokens come back with their records (#398): the same ones as
# before (a revoked one's record is a tombstone, and stays revoked).
vm 'sudo sparewall token list -o json' > tokens-after.json
api_tokens() { jq -c '[.[] | select(.name | startswith("session-") | not) | .name] | sort' "$1"; }
[ "$(api_tokens tokens-after.json)" = "$(api_tokens tokens-before.json)" ] \
    || fail "the API tokens differ after the restore: $(api_tokens tokens-after.json), not $(api_tokens tokens-before.json)"
vm 'ip -br link' | grep -q '^uplink ' || fail "port not named uplink after the restore"
deadline=$((SECONDS + 180))
until vm 'sudo sparewall health' >/dev/null 2>&1; do
    [ $SECONDS -lt $deadline ] || { vm 'sudo sparewall health --verbose' || true; fail "health not ok after the restore"; }
    sleep 5
done
vm 'sudo sparewall health --verbose'
# The restored lease is honoured, and the policy holds again.
dhcp_script
[ "$(lease users)" = 192.0.2.20 ] || fail "users lost its reservation after the restore"
can users 192.0.2.1 || fail "users cannot ping the gateway after the restore"
takes_password "$(admin_hash)" 'console only' || fail "the admin password was not restored"
# The restored secrets were sealed to the new node's own TPM; a backup
# unseals them.
vm 'sudo sparewall backup' 2>&1 | tee backup-after.txt
grep -q snapshot backup-after.txt || fail "no backup after the restore"

log "the guest agent"
# The VM has the agent's channel, as libvirt gives one by default: the
# agent answers what a hypervisor needs for a consistent snapshot, and
# refuses the rest.
qga() { sudo python3 -I "$HERE/qga.py" "$WORK/qga.sock" "$@"; }
vm 'systemctl is-active qemu-guest-agent' || fail "the guest agent is not running"
qga guest-ping | jq -e '.return' >/dev/null || fail "the guest agent does not answer"
qga guest-network-get-interfaces \
    | jq -e --arg mac "$MAC" '.return[] | select(."hardware-address" == $mac) | ."ip-addresses" | length > 0' >/dev/null \
    || fail "the guest agent does not report the management address"
qga guest-get-fsinfo | jq -e '.return | length > 0' >/dev/null \
    || fail "the guest agent reports no filesystems"
# Freeze and thaw in one call, so a failed check cannot leave the node frozen.
qga guest-fsfreeze-freeze guest-fsfreeze-status guest-fsfreeze-thaw | tee qga-freeze.json
jq -se '.[0].return > 0 and .[1].return == "frozen" and .[2].return > 0' qga-freeze.json >/dev/null \
    || fail "the guest agent could not freeze and thaw the filesystems"
[ "$(qga guest-fsfreeze-status | jq -r .return)" = thawed ] || fail "the filesystems are still frozen"
vm true || fail "the node does not answer after a thaw"
for c in 'guest-exec:{"path": "/bin/true"}' 'guest-file-open:{"path": "/etc/shadow"}' \
         'guest-ssh-add-authorized-keys:{"username": "admin", "keys": []}' \
         'guest-set-user-password:{"username": "admin", "password": "", "crypted": false}'; do
    qga "$c" | jq -e '.error.desc | test("disabled")' >/dev/null \
        || fail "the guest agent allows ${c%%:*}"
done

log "a newer release's document: the node runs the newest generation it reads, and recovers (#168, #169)"
# A schema revision and a field this release does not know, as a newer
# release's document leaves it after an image rollback. Written in place,
# so the file keeps its label.
gen=$(vm 'sudo sparewall status -o json' | jq .sync.active)
doc=/var/lib/sparewall/generations/$gen/document.json
vm "sudo jq -c '.schema = 99 | .management.from_the_future = true' $doc > /tmp/doc.json && sudo sh -c 'cat /tmp/doc.json > $doc'"
vm 'sudo systemctl reboot' || true
sleep 15
wait_ssh 600
vm 'systemctl is-active sparewall-early.service sparewalld.service' \
    || fail "a coordinator unit failed on an unreadable document: $(vm 'sudo journalctl -b -u sparewall-early -u sparewalld --no-pager | tail -20' || true)"
check_level() { vm 'sudo sparewall status -o json' | jq -r --arg c "$1" '.health.checks[] | select(.name == $c) | .level'; }
[ "$(check_level generation)" = failed ] \
    || fail "health does not report the unreadable generation: $(vm 'sudo sparewall health --verbose' || true)"
# Captured first: grep -q stops reading, and pipefail would take vm's
# SIGPIPE for a failure.
vm 'sudo sparewall health --verbose' > unreadable-health.txt || true
grep -q "generation $gen cannot be read" unreadable-health.txt \
    || fail "health does not say which generation cannot be read: $(cat unreadable-health.txt)"
grep -q "needs schema revision 99" unreadable-health.txt \
    || fail "health does not say the generation needs a newer schema: $(cat unreadable-health.txt)"
grep -qE "running generation [0-9]+, the newest it reads" unreadable-health.txt \
    || fail "the node does not run an older generation in its place: $(cat unreadable-health.txt)"
vm 'sudo sparewall rollback' >/dev/null || fail "cannot roll back from an unreadable generation"
[ "$(check_level generation)" = ok ] || fail "generation not ok after the rollback: $(vm 'sudo sparewall health --verbose' || true)"
[ "$(check_level applied)" = ok ] || fail "the rollback is not applied: $(vm 'sudo sparewall health --verbose' || true)"

log "verified boot: every object has fs-verity (#526)"
[ "$(check_level verified-boot)" = ok ] \
    || fail "verified-boot is not ok: $(vm 'sudo sparewall health --verbose' || true)"
[ "$(vm 'sudo ostree config --repo=/sysroot/ostree/repo get ex-integrity.fsverity')" = true ] \
    || fail "the repository does not ask ostree for fs-verity"
# lsattr's V: fs-verity.
lacking() {
    vm 'sudo sh -c "find /sysroot/ostree/repo/objects -name \"*.file\" -type f -print0 | xargs -0 lsattr"' \
        | grep -vc '^[^ ]*V' || true
}
n=$(lacking)
[ "$n" = 0 ] || fail "$n objects lack fs-verity"
# Run again, it finds nothing to do, quickly, and changes nothing.
config=$(vm 'sudo stat -c "%i %y" /sysroot/ostree/repo/config')
t0=$SECONDS
vm 'sudo systemctl start sparewall-verity-ready.service'
took=$((SECONDS - t0))
vm 'sudo cat /var/lib/sparewall/verity.json' | jq -e '.state == "ready" and .enabled == 0' >/dev/null \
    || fail "a second run was not a no-op: $(vm 'sudo cat /var/lib/sparewall/verity.json' || true)"
[ "$took" -lt 30 ] || fail "a second run took ${took}s"
[ "$(vm 'sudo stat -c "%i %y" /sysroot/ostree/repo/config')" = "$config" ] \
    || fail "a second run rewrote the repository's config"
echo "second run: ${took}s"

log "verified boot: an image that requires fs-verity boots verified (#327)"
# As #327's image will: composefs with verity required, in prepare-root's
# config and in the initramfs that reads it, and the label sparewall
# upgrade checks (#530). The image names a dracut module for clevis,
# which it doesn't install (#328).
printf '%s\n' "FROM $IMAGE" \
    'LABEL org.sparewall.verified-boot=required' \
    'RUN sed -i "s/^enabled = yes$/enabled = verity/" /usr/lib/ostree/prepare-root.conf \' \
    '    && grep -qx "enabled = verity" /usr/lib/ostree/prepare-root.conf \' \
    '    && kver=$(ls /usr/lib/modules) \' \
    '    && dracut --force --no-hostonly --omit "clevis clevis-pin-tpm2" /usr/lib/modules/$kver/initramfs.img $kver' \
    > verity.Containerfile
sudo podman build -q -t localhost/sparewall:verity -f verity.Containerfile "$(mktemp -d)" >/dev/null
# From a registry, so the node pulls only the layers it lacks.
sudo podman run -d --name sw-registry -p 5000:5000 quay.io/libpod/registry:2.8.2 >/dev/null
deadline=$((SECONDS + 30))
until curl -sf http://127.0.0.1:5000/v2/ >/dev/null; do
    [ $SECONDS -lt $deadline ] || fail "the registry did not start"
    sleep 1
done
sudo podman push -q --tls-verify=false localhost/sparewall:verity docker://127.0.0.1:5000/sparewall:verity
printf '[[registry]]\nlocation = "10.0.2.2:5000"\ninsecure = true\n' \
    | vm 'sudo tee /etc/containers/registries.conf.d/50-test.conf >/dev/null'
vm 'sudo jq ".transports.docker[\"10.0.2.2:5000\"] = [{\"type\": \"insecureAcceptAnything\"}]" /etc/containers/policy.json > /tmp/policy.json && sudo install -m 0644 /tmp/policy.json /etc/containers/policy.json'
VERITY_IMAGE=10.0.2.2:5000/sparewall:verity

log "sparewall upgrade refuses it on a node that isn't ready (#530)"
# As an XFS node's readiness step reports, until the next run rewrites it.
vm 'sudo cp -p /var/lib/sparewall/verity.json /var/lib/sparewall/verity.json.real && sudo jq ".state = \"unsupported\" | .reason = \"the root filesystem is xfs, which has no fs-verity\"" /var/lib/sparewall/verity.json.real | sudo tee /var/lib/sparewall/verity.json >/dev/null'
check=$(vm "sudo sparewall upgrade --check --image $VERITY_IMAGE" 2>&1) || true
grep -q "requires fs-verity" <<<"$check" || fail "upgrade --check offers it on a node that isn't ready: $check"
if out=$(vm "sudo sparewall upgrade --image $VERITY_IMAGE" 2>&1); then
    fail "sparewall upgrade went ahead on a node that isn't ready: $out"
fi
grep -q "rebuild it from 0.13.0" <<<"$out" || fail "the refusal doesn't say to rebuild: $out"
vm 'sudo bootc status --format=json' | jq -e '.status.staged == null' >/dev/null \
    || fail "the refused image was staged"
vm 'sudo mv /var/lib/sparewall/verity.json.real /var/lib/sparewall/verity.json'

log "sparewall upgrade installs it on a node that is ready"
boot_id=$(vm 'cat /proc/sys/kernel/random/boot_id')
# The command follows the upgrade until the node reboots, which drops
# the session: keepalives notice, and the timeout bounds the rest.
timeout 1800 "${SSH[0]}" -o ServerAliveInterval=10 -o ServerAliveCountMax=6 "${SSH[@]:1}" \
    "sudo sparewall upgrade --image $VERITY_IMAGE" | tail -3 || true
rebooted() { local b; b=$(vm 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null) && [ -n "$b" ] && [ "$b" != "$boot_id" ]; }
deadline=$((SECONDS + 900))
until rebooted; do
    [ $SECONDS -lt $deadline ] || fail "the node did not reboot into the verity image"
    sleep 10
done
wait_ssh 600
vm 'systemctl is-system-running --wait' || vm 'systemctl --failed --no-legend'
vm 'grep -qx "enabled = verity" /usr/lib/ostree/prepare-root.conf' || fail "the node did not boot the verity image"
# ostree turned fs-verity on for what the upgrade wrote. A node that
# wasn't ready would have stopped in the initramfs, with no rollback
# (#328).
n=$(lacking)
[ "$n" = 0 ] || fail "$n objects lack fs-verity after the upgrade"
# composefs's overlay over the objects, refusing any without fs-verity.
root=$(vm 'findmnt -no FSTYPE,OPTIONS /')
[[ $root == overlay*verity=require* ]] \
    || fail "the root is not verified: $root; $(vm 'sudo journalctl -b -u ostree-prepare-root --no-pager' || true)"
vm 'systemctl is-active sparewalld.service' >/dev/null || fail "sparewalld is not active on the verity image"
[ "$(check_level verified-boot)" = ok ] \
    || fail "verified-boot is not ok on the verity image: $(vm 'sudo sparewall health --verbose' || true)"

log "the coordinator's SELinux domain"
selinux_report vm fw1
selinux_health vm fw1
permissive_drill vm fw1
selinux_gate || exit 1
log "PASS"
