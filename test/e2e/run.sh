#!/usr/bin/env bash
# End-to-end test: the real lazypivpn on a real PiVPN server, in containers.
#
#   test/e2e/run.sh              # test this checkout
#   SRC=../other test/e2e/run.sh # test another checkout
#   KEEP=1 test/e2e/run.sh       # leave the containers running afterwards
#   RUN=1 test/e2e/run.sh        # 0 to 3: runs with another number can go side by side
#
# Needs Docker 29 or newer and Go. Nothing on this machine is changed: every
# container has its own network, and none of them runs in privileged mode.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
SRC=$(cd "${SRC:-$here/../..}" && pwd)
RUN=${RUN:-0}
[[ $RUN == [0-3] ]] || { echo "RUN must be 0 to 3" >&2; exit 1; }
IMAGE=lazypivpn-e2e
P=$IMAGE-$RUN
SRV=$P-server
# documentation addresses: "lan" is the home network behind the server, "wan"
# is the internet between the server and the devices
# (a quarter of each range per RUN)
LAN=192.0.2 WAN=198.51.100
first=$((RUN * 64))
PI=$LAN.$((first + 10)) NAS=$LAN.$((first + 20)) OTHER=$LAN.$((first + 21)) PUBLIC=$WAN.$((first + 10))
IFNAME=com.docker.network.endpoint.ifname
tmp=$(mktemp -d)
failed=0 passed=0

say()  { printf '\n== %s\n' "$*"; }
ok()   { passed=$((passed + 1)); printf '  ok    %s\n' "$*"; }
bad()  { failed=$((failed + 1)); printf '  FAIL  %s\n' "$*"; }
known() { printf '  KNOWN %s\n' "$*"; }
skip() { printf '  skip  %s\n' "$*"; }
# die is for a broken flow: later steps depend on it
die() {
  bad "$*"
  echo '--- screen'; screen || true
  echo '--- OpenVPN log'; srv journalctl -u openvpn@server -n 25 --no-pager -o cat || true
  exit 1
}

cleanup() {
  docker ps -aq --filter "label=$P" | xargs -r docker rm -f >/dev/null 2>&1 || true
  docker network rm $P-lan $P-wan >/dev/null 2>&1 || true
}
finish() {
  local rc=$?
  rm -rf "$tmp"
  if [[ -n ${KEEP:-} ]]; then
    printf '\nKept running. Look around with: docker exec -it %s tmux attach\n' "$SRV"
  else
    cleanup
  fi
  printf '\n%d passed, %d failed\n' "$passed" "$failed"
  [[ $rc -eq 0 && $failed -eq 0 ]] || exit 1
}

srv() { docker exec "$SRV" "$@"; }

# wait_for <seconds> <command...>: until the command succeeds
wait_for() {
  local end=$((SECONDS + $1)); shift
  until "$@" >/dev/null 2>&1; do
    ((SECONDS < end)) || return 1
    sleep 0.2
  done
}

# ---------- the terminal UI, driven with real key presses ----------

screen()  { srv tmux capture-pane -p; }
# one at a time: the UI reads keys that arrive together as pasted text
keys()    { srv sh -c 'for k; do tmux send-keys "$k"; sleep 0.04; done' - "$@"; }
typ()     { srv tmux send-keys -l -- "$1"; }
shows()   { screen | grep -qF -- "$1"; }
see()     { wait_for "${2:-15}" shows "$1" || die "the screen never showed: $1"; }
start_ui() {
  srv tmux kill-server >/dev/null 2>&1 || true
  srv tmux new-session -d -x 150 -y 50 lazypivpn
  see "[2] Profiles"
  wait_for 15 not_loading || die "lazypivpn keeps loading"
}
not_loading() { ! shows "loading"; }

pick() { # select a profile
  keys 2; for _ in {1..12}; do keys k; done
  for _ in {1..12}; do
    sleep 0.1
    if shows "Details: $1 "; then return; fi
    keys j
  done
  die "profile $1 is not in the list"
}
apply() { # confirm the preview
  see "enter apply"
  keys Enter
  see "press any key" 60
  shows "✓" || die "the change failed"
  keys Escape
  see "[2] Profiles"
}
refresh() { keys r; sleep 1; }
refreshed() { refresh; shows "$1"; }

has_password_field() { # closes the form again
  keys 2 a; see "Add profile"
  local r=1; shows "Password" && r=0
  keys Escape
  return $r
}
add_full() { # name [password]
  keys 2 a; see "Add profile"; typ "$1"
  if [[ -n ${2:-} ]]; then keys Tab Tab; typ "$2"; keys Tab; typ "$2"; fi
  keys Enter; see "enter apply"
  if [[ -n ${2:-} ]] && shows "$2"; then bad "the preview shows the password"; fi
  apply
}
fill_limited() { # name ip proto ports
  keys 2 l; see "Add limited profile"; typ "$1"
  # Shift+Tab from the first field wraps to "+ add target"; the target's four
  # fields are right above it, whatever fields come before them
  keys BTab BTab; keys BTab; typ "$4"; keys BTab; typ "$3"; keys BTab; typ "$2"
  keys Enter
}
previewed_or_refused() { shows "enter apply" || shows "no *filter table"; }

# ---------- devices ----------

device() { # name: a container with only the VPN as a way into the home network
  docker run -d --init --name "$P-$1" --label $P --network $P-wan --cap-add NET_ADMIN --device /dev/net/tun \
    "$IMAGE" sleep infinity >/dev/null
}
give() { # device profile: copy the .ovpn to the device, which keeps it
  srv cat "/home/pi/ovpns/$2.ovpn" > "$tmp/c.ovpn" || die "no .ovpn for $2"
  docker cp -q "$tmp/c.ovpn" "$P-$1:/root/c.ovpn"
}
# dial <device> [password]: succeeds once the tunnel is up. The short time-outs
# make a refused device give up instead of trying forever.
dial() {
  local d=$P-$1 pw=()
  hang_up "$1"
  if [[ -n ${2:-} ]]; then
    printf '%s\n' "$2" > "$tmp/pw"; docker cp -q "$tmp/pw" "$d:/root/pw"
    pw=(--askpass /root/pw)
  fi
  docker exec "$d" sh -c 'rm -f /root/log; exec openvpn "$@"' - --config /root/c.ovpn --daemon --log /root/log \
    --hand-window 10 --connect-retry 1 1 --connect-retry-max "${RETRIES:-1}" "${pw[@]}" || return 1
  wait_for 30 settled "$1" && connected "$1"
}
connected() { docker exec "$P-$1" grep -q 'Initialization Sequence Completed' /root/log; }
settled()   { connected "$1" || ! docker exec "$P-$1" pgrep -x openvpn; }
hung_up()   { ! docker exec "$P-$1" pgrep -x openvpn; }
hang_up()   { docker exec "$P-$1" pkill -x openvpn || true; wait_for 10 hung_up "$1" || die "OpenVPN on $1 does not stop"; }

get() { docker exec "$P-$1" curl -sf -o /dev/null --connect-timeout 2 -m 3 "http://$2/"; }
reaches() { if wait_for 5 get "$1" "$2"; then ok "$1 reaches $2"; else bad "$1 cannot reach $2"; fi; }
blocked() { if get "$1" "$2"; then bad "$1 reaches $2, which must be blocked"; else ok "$1 cannot reach $2"; fi; }
# named <profile>: Pi-hole's stand-in knows it by its VPN IP, and by no other
named() {
  local ip got; ip=$(srv awk '/^ifconfig-push/ {ip=$2} END {print ip}' "/etc/openvpn/ccd/$1")
  got=$(ask "$1.pivpn")
  if [[ -n $ip && $got == "$ip" && $(ask -x "$ip") == "$1.pivpn." ]]; then ok "Pi-hole knows $1 as $ip"
  else bad "Pi-hole has ${got//$'\n'/ and } for $1, which has ${ip:-no address}"; fi
}
ask() { srv dig +short +tries=1 +time=2 -p 5353 @127.0.0.1 "$@"; }
must_connect() { # device profile [password]
  give "$1" "$2"; if dial "$1" "${3:-}"; then ok "$1 connects"; else docker exec "$P-$1" tail -20 /root/log || true; die "$1 cannot connect"; fi; }

# ---------- setup ----------

setup() {
  say "Build lazypivpn from $SRC and the image"
  (cd "$SRC" && CGO_ENABLED=0 go build -trimpath -o "$tmp/lazypivpn" ./cmd/lazypivpn)
  docker build -q -t "$IMAGE" "$here" >/dev/null

  say "Start the home network, the server and the devices"
  docker network create --subnet $LAN.$first/26 $P-lan >/dev/null
  docker network create --subnet $WAN.$first/26 $P-wan >/dev/null
  # fixed interface names: Docker can swap them at a restart, and PiVPN's NAT
  # rule is for eth0
  docker run -d --name "$SRV" --hostname pivpn --label $P --network "name=$P-lan,ip=$PI,driver-opt=$IFNAME=eth0" \
    --cgroupns=private --security-opt writable-cgroups=true \
    --cap-add NET_ADMIN --device /dev/net/tun --sysctl net.ipv4.ip_forward=1 \
    --tmpfs /run --tmpfs /run/lock --tmpfs /tmp "$IMAGE" >/dev/null
  local web='for p in 80 81; do python3 -m http.server $p -d /var/empty & done; wait'
  docker run -d --init --name $P-nas --label $P --network $P-lan --ip $NAS "$IMAGE" sh -c "mkdir -p /var/empty; $web" >/dev/null
  docker run -d --init --name $P-other --label $P --network $P-lan --ip $OTHER "$IMAGE" sh -c "mkdir -p /var/empty; $web" >/dev/null
  device laptop; device tv

  say "Install PiVPN"
  wait_for 20 srv systemctl is-active multi-user.target || die "systemd did not start"
  sed "s/@PI@/$PI/; s/@GATEWAY@/$LAN.$((first + 1))/; s/@PUBLIC@/$PUBLIC/" "$here/pivpn.conf" > "$tmp/pivpn.conf"
  docker cp -q "$tmp/pivpn.conf" "$SRV:/root/pivpn.conf"
  # -t: without a terminal the installer does not wait for its own downloads
  docker exec -t -e DEBIAN_FRONTEND=noninteractive "$SRV" bash /usr/local/share/pivpn/auto_install/install.sh \
    --unattended /root/pivpn.conf --giturl /usr/local/share/pivpn --gitbranch pinned --noipv6 > "$tmp/install.log" 2>&1 \
    || { tail -40 "$tmp/install.log"; die "PiVPN's installer failed"; }
  docker network connect --ip $PUBLIC --driver-opt $IFNAME=eth1 $P-wan "$SRV"
  docker cp -q "$tmp/lazypivpn" "$SRV:/usr/local/bin/lazypivpn"
  srv mkdir -p /var/empty
  srv systemd-run -q --unit=pi-web python3 -m http.server 8000 -d /var/empty
  wait_for 10 srv systemctl is-active openvpn@server || die "OpenVPN does not run"
  ok "PiVPN runs"
  # Pi-hole's DNS server is dnsmasq; PiVPN points it to this file
  srv sh -ec '
    : > /etc/pivpn/hosts.openvpn
    printf "[Service]\nExecStart=/usr/local/bin/pihole-FTL -k -p 5353 -R -h --addn-hosts=/etc/pivpn/hosts.openvpn\n[Install]\nWantedBy=multi-user.target\n" > /etc/systemd/system/pihole-FTL.service
    systemctl enable -q --now pihole-FTL'
}

# ---------- tests, in order: each one builds on the server the last one left ----------

t_full() {
  say "Full-access profile"
  blocked laptop $NAS:80 # without the VPN there is no way in
  add_full laptop
  must_connect laptop laptop
  reaches laptop $NAS:80; reaches laptop $OTHER:81; reaches laptop 10.8.0.1:8000
}

t_limited() {
  say "Limited profile"
  fill_limited tv $NAS tcp 80
  wait_for 15 previewed_or_refused || die "no preview"
  if shows "no *filter table"; then
    # up to v0.3.0: a fresh PiVPN has only a *nat table in rules.v4
    known "this version cannot add a limited profile on a fresh PiVPN (no *filter table); adding an empty one"
    keys Escape
    srv sh -c 'printf "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n" >> /etc/iptables/rules.v4'
    refresh
    fill_limited tv $NAS tcp 80
  fi
  apply
  must_connect tv tv
  reaches tv $NAS:80
  blocked tv $NAS:81; blocked tv $OTHER:80; blocked tv 10.8.0.1:8000; blocked tv $PI:8000
  reaches laptop $NAS:81 # the limits are for the tv only
  refresh; pick tv; see "limited"
  named laptop; named tv
  # an address left by a version that did not correct it
  srv sh -c 'sed -i "s/.* tv.pivpn/10.8.0.77 tv.pivpn/" /etc/pivpn/hosts.openvpn; killall -SIGHUP pihole-FTL'
  refresh; pick tv; keys e; sleep 0.5; keys Enter; apply
  named tv
}

t_hooks() {
  say "Repair the firewall"
  local hook; hook=$(srv iptables -S FORWARD | grep -- '-j LAZYPIVPN$') || die "no hook in FORWARD"
  srv iptables ${hook/#-A/-D}
  reaches tv $NAS:81 # proves that the hook is what blocks it
  refresh; see "press F to repair"
  keys F; apply
  blocked tv $NAS:81; reaches tv $NAS:80
}

t_disconnect() {
  say "Disconnect one device"
  refresh; pick laptop; keys D; see "Not possible yet"; keys Escape
  srv sh -c 'printf "management /run/openvpn-mgmt.sock unix\nmanagement-client-user root\n" >> /etc/openvpn/server.conf; systemctl restart openvpn@server'
  RETRIES=0 must_connect laptop laptop; RETRIES=0 must_connect tv tv
  # OpenVPN writes its status file every 20 seconds
  pick laptop; wait_for 30 refreshed "D disconnect" || die "the UI does not show that laptop is connected"
  keys D; apply
  wait_for 10 docker exec $P-laptop grep -q 'server-pushed connection reset\|SIGUSR1' /root/log \
    && ok "laptop was disconnected" || bad "laptop kept its connection"
  docker exec $P-tv grep -q 'connection reset\|SIGUSR1' /root/log && bad "tv was disconnected too" || ok "tv stayed connected"
}

t_password() {
  say "Profile with a password"
  has_password_field || { skip "this version has no password field"; return; }
  local pw='s3cret: $wo\rd "q"'
  add_full phone "$pw"
  srv grep -q 'BEGIN ENCRYPTED PRIVATE KEY' /home/pi/ovpns/phone.ovpn && ok "the key is encrypted" || bad "the key is not encrypted"
  srv grep -rqF 's3cret' /var/log/lazypivpn.log /home/pi/ovpns /etc/pivpn && bad "the password is in a file" || ok "the password is in no file"
  give laptop phone
  if dial laptop "wrong word"; then bad "connects with a wrong password"
  elif docker exec $P-laptop grep -qi 'private key password verification failed\|bad decrypt\|cannot load private key' /root/log; then ok "a wrong password is refused"
  else docker exec $P-laptop tail -5 /root/log; bad "refused, but not because of the password"; fi
  must_connect laptop phone "$pw"
  reaches laptop $NAS:80
}

t_restore() {
  say "Restore a missing .ovpn"
  srv cp /home/pi/ovpns/tv.ovpn /root/tv.before
  refresh; pick tv; keys x; apply
  srv test ! -e /home/pi/ovpns/tv.ovpn || die "the .ovpn is still there"
  if ! shows "o restore .ovpn"; then
    skip "this version cannot restore it"; srv install -o pi -g pi -m 640 /root/tv.before /home/pi/ovpns/tv.ovpn; return
  fi
  keys o; apply
  must_connect tv tv; reaches tv $NAS:80; blocked tv $NAS:81
  # without PiVPN's own copy the file is made again; the VPN IP and limits must stay
  srv sh -c 'rm /etc/openvpn/easy-rsa/pki/tv.ovpn'
  refresh; pick tv; keys x; apply; keys o; apply
  must_connect tv tv; reaches tv $NAS:80; blocked tv $NAS:81
  named tv
  if srv test -e /home/pi/ovpns/phone.ovpn; then # made again, it must keep its password
    srv rm /home/pi/ovpns/phone.ovpn /etc/openvpn/easy-rsa/pki/phone.ovpn
    refresh; pick phone; keys o; apply
    srv grep -q 'BEGIN ENCRYPTED PRIVATE KEY' /home/pi/ovpns/phone.ovpn && ok "phone still has a password" || bad "phone lost its password"
  fi
}

t_restart() {
  say "Restart the server"
  srv tmux kill-server || true
  docker restart "$SRV" >/dev/null
  wait_for 30 srv systemctl is-active openvpn@server || die "OpenVPN does not start after a restart"
  must_connect tv tv
  reaches tv $NAS:80; blocked tv $NAS:81; blocked tv $OTHER:80
  start_ui
}

# What dockerd does to the firewall when it starts: it keeps an existing
# DOCKER-USER chain and puts its own jumps at the top of FORWARD. Port 81 on the
# NAS stands for a published container port.
start_docker() {
  srv sh -ec '
    iptables -N DOCKER-USER 2>/dev/null || true
    iptables -N DOCKER-FORWARD
    iptables -A DOCKER-FORWARD -d '"$NAS"' -p tcp --dport 81 -j ACCEPT
    iptables -I FORWARD -j DOCKER-FORWARD
    iptables -I FORWARD -j DOCKER-USER'
}

t_docker() {
  say "Docker on the server"
  start_docker
  reaches tv $NAS:81 # proves that Docker's rules go around the limits
  refresh; see "press F"; keys F; apply
  blocked tv $NAS:81
  srv tmux kill-server || true
  docker restart "$SRV" >/dev/null
  wait_for 30 srv systemctl is-active openvpn@server || die "OpenVPN does not start after a restart"
  start_docker
  must_connect tv tv
  reaches tv $NAS:80; blocked tv $NAS:81
  start_ui
}

t_revoke() {
  say "Revoke a profile"
  must_connect laptop laptop # the same file must stop working below
  pick laptop; keys d; see "Revoke laptop?"; keys y; apply
  local since; since=$(srv date +%s)
  # PiVPN takes a revoked device off its tls-crypt-v2 list, which OpenVPN checks
  # even before the certificate
  if dial laptop; then bad "the revoked laptop still connects"
  elif srv journalctl -u openvpn@server --since "@$since" -o cat | grep -q 'TLS CRYPT V2 VERIFY SCRIPT ERROR\|certificate revoked'; then ok "the revoked laptop is refused"
  else bad "the laptop is refused, but the server does not say why"; fi
  [[ -z $(ask laptop.pivpn) ]] && ok "Pi-hole forgot laptop" || bad "Pi-hole still knows laptop"
  must_connect tv tv; reaches tv $NAS:80; blocked tv $NAS:81
}

command -v go >/dev/null || { echo "Go is not on the PATH" >&2; exit 1; }
cleanup # of a run that was kept or killed
trap finish EXIT
setup
start_ui
t_full
t_limited
t_hooks
t_disconnect
t_password
t_restore
t_restart
t_docker
t_revoke
