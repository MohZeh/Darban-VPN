#!/usr/bin/env bash
# Prepares a fresh Ubuntu 24.04 or 26.04 VPS: current OpenVPN from the OpenVPN project's stable repository, the
# Virtual HWE kernel only if the running kernel lacks the ovpn module (no DKMS or headers), a new CA and server.
# Refuses to run on a server that already has an OpenVPN configuration or a PKI it did not create.
# A setup that stopped half way continues when it runs again.
#   server-setup.sh [--host NAME|IP] [--port N] [--proto udp|tcp|both] [--tcp-port N] [--subnet A.B.C.0] [--dns "IP [IP]"] [--split-tunnel] [--open-ufw] [--install-kernel] [--yes]
# Only the address and port are asked, and Enter accepts a usable default for each. UDP is the default protocol, and
# the protocol is never asked: --proto tcp or both, and --tcp-port, are options only. --yes takes those defaults
# without asking, and leaves ufw alone without --open-ufw. The details of each step go to a log file.
set -Eeuo pipefail
umask 077
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
source ./lib/common.sh
source ./lib/ui.sh

OS_RELEASE=/etc/os-release
PKI=/root/pki
EASYRSA_BIN=/usr/share/easy-rsa/easyrsa
SERVER_DIR=/etc/openvpn/server
CONFIG_DIR=/etc/darban
# The TCP MSS of the NAT rules comes from the tool's config file there, when one is kept from before.
DARBAN_CONFIG=$CONFIG_DIR/config
APT_KEY=/etc/apt/keyrings/openvpn-repo-public.asc
APT_LIST=/etc/apt/sources.list.d/openvpn-aptrepo.list
SYSCTL_FILE=/etc/sysctl.d/99-darban.conf
MODULES_FILE=/etc/modules-load.d/darban-ovpn.conf
NAT_UNIT=/etc/systemd/system/darban-nat.service
TUN_DEV=/dev/net/tun
UNIT=openvpn-server@server.service
SERVER_NAME=darban-server
DEFAULT_DNS='1.1.1.1 9.9.9.9'
MIN_BOOT_FREE_KB=150000
# UDP and TCP in one OpenVPN need this version or newer; the same number as OPENVPN_BOTH_MIN in lib/darban/paths.sh.
OPENVPN_BOTH_MIN=2.7.5
MARKER=$CONFIG_DIR/.server-setup-started
# The comment on each ufw rule this setup adds; Remove everything deletes only a rule that still carries it.
# Not the name of the repository: the rules of every installed server have it, so it never changes.
UFW_TAG=Darban-OVPN
TOOL=/usr/local/sbin/darban
SETUP_LOG=/var/log/darban-setup.log
TOOL_LIB=/usr/local/lib/darban
OUT_DIR=/root/openvpn-clients
# Never stop for a question, and never restart services such as sshd behind the user's back.
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l

die() { fail "$*"; exit 1; }
port_busy() { darban_port_busy udp "$1"; }
tcp_busy() { darban_port_busy tcp "$1"; }
listen_text() {
    # "UDP 1543", "TCP 443" or "UDP 1543 and TCP 443": what OpenVPN listens on.
    local text=''
    if [[ -n $PORT ]]; then text="UDP $PORT"; fi
    if [[ -n $TCP_PORT ]]; then text+="${text:+ and }TCP $TCP_PORT"; fi
    printf '%s' "$text"
}
ports_label() {
    # "1543/UDP", "443/TCP" or "1543/UDP + 443/TCP".
    local text=''
    if [[ -n $PORT ]]; then text="$PORT/UDP"; fi
    if [[ -n $TCP_PORT ]]; then text+="${text:+ + }$TCP_PORT/TCP"; fi
    printf '%s' "$text"
}
openvpn_version_text() {
    # The version of the OpenVPN installed here, or "an unknown version".
    local have
    have=$( { openvpn --version 2>/dev/null || true; } | awk 'NR == 1 && $1 == "OpenVPN" && $2 ~ /^[0-9]+\.[0-9]+(\.[0-9]+)?/ {sub(/[^0-9.].*$/, "", $2); print $2}')
    printf '%s' "${have:-an unknown version}"
}
openvpn_both_ok() {
    local have
    have=$(openvpn_version_text)
    [[ $have =~ ^[0-9] && $(printf '%s\n%s\n' "$OPENVPN_BOTH_MIN" "$have" | sort -V | head -n 1) == "$OPENVPN_BOTH_MIN" ]]
}
resume_listener() {
    # resume_listener <udp|tcp>: the port of that protocol in the server.conf an earlier run of this setup wrote.
    awk -v p="$1" '
        $1 == "local" { n++; if ($4 == p) at = $3 }
        $1 == "port" { port = $2 }
        $1 == "proto" { proto = $2 }
        END {
            if (n) { if (at != "") print at }
            else if ((p == "udp" && proto == "udp4") || (p == "tcp" && proto == "tcp4-server")) print port
        }' "$SERVER_DIR/server.conf" 2>/dev/null || true
}
check_options() {
    # The values given on the command line, before anything is read from or changed on this server.
    if [[ -n $PROTO && $PROTO != udp && $PROTO != tcp && $PROTO != both ]]; then die "--proto must be udp, tcp or both: $PROTO"; fi
    if [[ -n $TCP_PORT ]]; then
        if [[ -z $PROTO || $PROTO == udp ]]; then die '--tcp-port needs --proto tcp or --proto both.'; fi
        if ! { valid_port "$TCP_PORT" || [[ $TCP_PORT == 443 ]]; }; then die "The TCP port must be a number from 1024 to 65535, or 443: $TCP_PORT"; fi
        TCP_PORT=$((10#$TCP_PORT))
    fi
    if [[ $PROTO == tcp && -n $PORT ]]; then die '--port is the UDP port. With --proto tcp, give the TCP port with --tcp-port.'; fi
}
run_step() {
    # run_step <text> <function>...: one line on the screen, and the details in the log. A function whose failure does
    # not stop the setup says so in STEP_WARNING, which the screen then shows instead of a done step.
    local name=$1 work
    shift
    STEP=$((STEP + 1))
    STEP_WARNING=''
    if (( UI_TTY )); then
        printf '%s [%d/%d] %s%s' "$S_INFO" "$STEP" "$STEP_COUNT" "$name" "$S_ELL" || true
    else
        printf '%s [%d/%d] %s%s\n' "$S_INFO" "$STEP" "$STEP_COUNT" "$name" "$S_ELL" || true
    fi
    for work; do "$work" >>"$SETUP_LOG" 2>&1 </dev/null; done
    if (( UI_TTY )); then printf '\r\e[K' || true; fi
    if [[ -n $STEP_WARNING ]]; then warn "[$STEP/$STEP_COUNT] $name: $STEP_WARNING"; else ok "[$STEP/$STEP_COUNT] $name"; fi
}
public_address() {
    # This machine sits behind NAT, so only an outside service can say which address the internet sees.
    local url answer
    command -v curl >/dev/null || return 1
    for url in https://api.ipify.org https://ifconfig.me/ip; do
        answer=$(curl -4 -fsS --proto '=https' --proto-redir '=https' --tlsv1.2 --max-time 5 "$url" 2>/dev/null) || continue
        if valid_ipv4 "$answer" && ! is_private_ip "$answer"; then printf '%s\n' "$answer"; return 0; fi
    done
    return 1
}
# The random free UDP port of lib/common.sh, which Settings uses for TCP too.
free_port() { darban_free_port udp; }
easyrsa() { env EASYRSA_PKI="$PKI" EASYRSA_BATCH=1 "$EASYRSA_BIN" "$@" </dev/null >/dev/null; }
timed() {
    # timed <label> <command...>: the command, with its start and how long it took written to the log, so a
    # slow install shows which part was slow. Its exit status is the command's.
    local label=$1 start rc=0
    shift
    start=$SECONDS
    printf '== %s: started at %s\n' "$label" "$(date -u '+%H:%M:%S UTC')" || true
    "$@" || rc=$?
    printf '== %s: %s s, exit %s\n' "$label" "$((SECONDS - start))" "$rc" || true
    return "$rc"
}
# A fresh VPS often runs unattended-upgrades right after boot, so wait for the dpkg lock instead of failing.
apt_run() { apt-get -o DPkg::Lock::Timeout=300 -o Acquire::Retries=3 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "$@"; }
# apt marks an upgrade with the old version in brackets. Those packages were already here, so they are
# neither shown as new nor recorded for removal.
new_packages() { awk '$1=="Inst" && $3 !~ /^\[/ {print $2}'; }
in_container() { command -v systemd-detect-virt >/dev/null && systemd-detect-virt --container --quiet; }
on_exit() {
    # What it says follows how far the setup came, not the exit status, which can be 0 here when a signal such as
    # Ctrl+C ended the setup.
    # Back to the terminal, even if a step that was writing to the log called exit.
    exec 1>&3 2>&4
    ui_restore
    if (( CERTBOT_RUNNING )); then
        # Stopped while certbot was being installed: the server is complete, so there is nothing to undo.
        say
        warn 'The setup was stopped while it installed certbot, which only the links use.'
        say 'OpenVPN is set up and running. To go on, run the same install command again.'
    elif (( CHANGES_STARTED )); then
        say
        if [[ -s $SETUP_LOG ]]; then
            say "The last lines of $SETUP_LOG:"
            tail -n 20 "$SETUP_LOG" | sed 's/^/  /' || true
            say
        fi
        warn 'The setup did not finish.'
        say 'To try again, run the same command. It continues from where it stopped.'
        say 'To undo everything it did so far:'
        say "  sudo bash $TOOL_LIB/remove-server.sh --yes"
    fi
}
check_system() {
    local id='' version=''
    [[ $EUID == 0 ]] || die 'Run with sudo/root.'
    darban_setup_lock || exit 1
    [[ -r $OS_RELEASE ]] || die "Cannot read $OS_RELEASE."
    id=$(awk -F= '$1=="ID" {gsub(/"/,"",$2); print $2}' "$OS_RELEASE")
    version=$(awk -F= '$1=="VERSION_ID" {gsub(/"/,"",$2); print $2}' "$OS_RELEASE")
    case $id/$version in
        ubuntu/24.04) REPO_SUITE=noble ;;
        ubuntu/26.04) REPO_SUITE=resolute ;;
        *) die "This setup supports Ubuntu 24.04 and 26.04 only; this is ${id:-unknown} ${version:-unknown}." ;;
    esac
    KERNEL_PKG=linux-image-virtual-hwe-$version
    ARCH=$(dpkg --print-architecture)
    [[ $ARCH == amd64 || $ARCH == arm64 ]] || die "Unsupported architecture: $ARCH."
    command -v systemctl >/dev/null || die 'systemd is required.'
    # A record without the last step, and no installed tool, means an earlier run of this setup stopped half way.
    if [[ -e $MARKER && ! -e $TOOL ]] && ! grep -qx setup_complete "$MARKER"; then RESUMING=1; fi
    if [[ -e $SERVER_DIR/server.conf ]] && (( ! RESUMING )); then die "$SERVER_DIR/server.conf already exists. Nothing was changed."; fi
    if [[ -e $PKI && ! -e $MARKER ]]; then die "$PKI already exists and this setup did not create it. Nothing was changed."; fi
    # OpenVPN runs as a user of its own, which this setup makes. One that someone else made is never taken over.
    if darban_openvpn_foreign; then echo 'Nothing was changed.' >&2; exit 1; fi
    # Some VPS containers do not offer a TUN device at all, and OpenVPN cannot run without one.
    modprobe tun 2>/dev/null || true
    [[ -c $TUN_DEV ]] || die "$TUN_DEV is missing. This VPS does not offer a TUN device; ask your provider to enable it."
    IFACE=$(ip -4 route show default | awk '{for (i=1; i<NF; i++) if ($i=="dev") {print $(i+1); exit}}')
    [[ $IFACE =~ ^[A-Za-z0-9_.@-]+$ ]] || die 'Cannot detect the network interface of the default route.'
    LOCAL_IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1; i<NF; i++) if ($i=="src") {print $(i+1); exit}}' || true)
    valid_ipv4 "$LOCAL_IP" || LOCAL_IP=''
    if command -v timedatectl >/dev/null && [[ $(timedatectl show -p NTPSynchronized --value 2>/dev/null || true) == no ]]; then
        warn 'The system clock is not synchronized. Certificates and the CRL depend on correct time.'
    fi
    if (( RESUMING )); then
        info 'An earlier setup did not finish. It continues from where it stopped.'
        # Its own OpenVPN may hold the port, and the address and network it chose stay the defaults.
        systemctl stop "$UNIT" >/dev/null 2>&1 || true
        RESUME_HOST=$(head -n 1 "$CONFIG_DIR/domain" 2>/dev/null || true)
        RESUME_PORT=$(resume_listener udp)
        RESUME_TCP=$(resume_listener tcp)
        if [[ -z $PROTO ]]; then
            if [[ -n $RESUME_PORT && -n $RESUME_TCP ]]; then PROTO=both; elif [[ -n $RESUME_TCP ]]; then PROTO=tcp; fi
        fi
        if [[ -z $VPN_NET ]]; then VPN_NET=$(awk '$1=="server" {print $2; exit}' "$SERVER_DIR/server.conf" 2>/dev/null || true); fi
    fi
}
choose_host() {
    local default='' resolved
    if [[ -n $LOCAL_IP ]] && ! is_private_ip "$LOCAL_IP"; then default=$LOCAL_IP; fi
    if [[ -z $default ]]; then default=$(public_address || true); fi
    if [[ -n $RESUME_HOST ]]; then default=$RESUME_HOST; fi
    if [[ -z $HOST ]] && (( ASSUME_YES )); then HOST=$default; fi
    if [[ -n $HOST ]]; then
        valid_endpoint "$HOST" || die "Not a valid hostname or IPv4 address: $HOST"
    elif (( ASSUME_YES )); then
        die 'Could not detect a public IPv4 address. Give the address clients connect to: --host NAME|IP'
    else
        say
        printf '%s Step 1 of 2: Server address%s\n' "$C_BOLD" "$C_RESET"
        say ' Clients use this address to connect.'
        if [[ -n $default ]]; then
            say " Detected address: $default"
            say
            say "   Press Enter to use $default"
            say '   Or type another IP or hostname, then press Enter'
        else
            say ' The public address could not be detected.'
            say " Type this server's IP or hostname, then press Enter."
            say ' Example: 203.0.113.10 or vpn.example.com'
        fi
        say
        say ' With a domain name or a public IP, the tool can get a trusted certificate,'
        say ' so temporary links open without a browser warning.'
        say
        while :; do
            ask "Server address${default:+ [$default]} (Esc = cancel): " || die 'Cancelled; nothing was changed.'
            HOST=${REPLY:-$default}
            if [[ -n $HOST ]] && valid_endpoint "$HOST"; then break; fi
            warn 'Enter a hostname such as vpn.example.com, or an IPv4 address such as 203.0.113.10.'
        done
    fi
    HOST=${HOST,,}
    if [[ $HOST =~ ^[0-9.]+$ ]]; then
        if is_private_ip "$HOST"; then warn "$HOST is a private address; clients outside this network cannot reach it without port forwarding."; fi
        return 0
    fi
    info 'A DNS record must not be proxied (for example, Cloudflare must be DNS only): VPN traffic is not web traffic.'
    resolved=$(timeout 5 getent ahostsv4 "$HOST" 2>/dev/null | awk 'NR==1 {print $1}' || true)
    if [[ -z $resolved ]]; then
        warn "$HOST does not resolve to an IPv4 address yet. Clients need that DNS record before they can connect."
    elif [[ -n $default && $resolved != "$default" ]]; then
        warn "$HOST resolves to $resolved, but this server is $default. Check the DNS record."
    else
        ok "$HOST resolves to $resolved."
    fi
}
choose_port() {
    local default=${RESUME_PORT:-$(free_port)}
    # TCP only has no UDP port; choose_tcp_port asks for the one it has.
    if [[ $PROTO == tcp ]]; then return 0; fi
    if [[ -z $PORT ]] && (( ASSUME_YES )); then PORT=$default; fi
    if [[ -n $PORT ]]; then
        valid_port "$PORT" || die "Port must be a number from 1024 to 65535: $PORT"
        PORT=$((10#$PORT))
        if [[ $PORT != "$RESUME_PORT" ]] && port_busy "$PORT"; then die "UDP $PORT is already in use."; fi
        return 0
    fi
    say
    printf '%s Step 2 of 2: VPN port (UDP)%s\n' "$C_BOLD" "$C_RESET"
    if [[ -n $RESUME_PORT ]]; then
        say ' The earlier setup chose this port.'
    else
        say " A free port was picked at random, so this server does not stand out on 1194, the usual OpenVPN port."
    fi
    say
    say "   Press Enter to use $default"
    say '   Or type another port from 1024 to 65535, then press Enter'
    say
    while :; do
        ask "VPN port [$default] (Esc = cancel): " || die 'Cancelled; nothing was changed.'
        PORT=${REPLY:-$default}
        if ! valid_port "$PORT"; then warn "Enter a number from 1024 to 65535. Suggested: $default"; continue; fi
        PORT=$((10#$PORT))
        if [[ $PORT != "$RESUME_PORT" ]] && port_busy "$PORT"; then warn "Port $PORT is already in use. Suggested: $default"; continue; fi
        return 0
    done
}
choose_tcp_port() {
    # The TCP port of --proto tcp or both: --tcp-port; or the random free one, which Enter takes. TCP alone is the
    # only case that asks, in the place of the UDP port question; with both, the UDP port is the one asked.
    local default
    [[ $PROTO == tcp || $PROTO == both ]] || return 0
    default=${RESUME_TCP:-$(darban_free_port tcp "$PORT")}
    if [[ -z $TCP_PORT ]] && { (( ASSUME_YES )) || [[ $PROTO == both ]]; }; then TCP_PORT=$default; fi
    if [[ -n $TCP_PORT ]]; then
        if [[ $TCP_PORT != "$RESUME_TCP" ]] && tcp_busy "$TCP_PORT"; then die "TCP $TCP_PORT is already in use."; fi
        return 0
    fi
    say
    printf '%s Step 2 of 2: VPN port (TCP)%s\n' "$C_BOLD" "$C_RESET"
    say " A free port was picked at random, so this server does not stand out on 1194, the usual OpenVPN port."
    say
    say "   Press Enter to use $default"
    say '   Or type another port from 1024 to 65535, or 443 where only web ports are open'
    say
    while :; do
        ask "VPN port [$default] (Esc = cancel): " || die 'Cancelled; nothing was changed.'
        TCP_PORT=${REPLY:-$default}
        if ! { valid_port "$TCP_PORT" || [[ $TCP_PORT == 443 ]]; }; then warn "Enter a number from 1024 to 65535, or 443. Suggested: $default"; continue; fi
        TCP_PORT=$((10#$TCP_PORT))
        if [[ $TCP_PORT != "$RESUME_TCP" ]] && tcp_busy "$TCP_PORT"; then warn "Port $TCP_PORT is already in use. Suggested: $default"; continue; fi
        return 0
    done
}
choose_subnet() {
    # Not asked: the first free default is right almost everywhere. Settings > Advanced changes it later.
    local octet
    if [[ -n $VPN_NET ]]; then
        local clash
        valid_subnet "$VPN_NET" || die "The VPN network must be a private /24 ending in .0: $VPN_NET"
        if clash=$(subnet_conflict "$VPN_NET"); then die "$VPN_NET/24 overlaps the existing route $clash."; fi
        return 0
    fi
    for octet in {8..30}; do
        if ! subnet_conflict "10.$octet.0.0" >/dev/null; then
            VPN_NET=10.$octet.0.0
            return 0
        fi
    done
    die 'Could not find a free private network. Choose one: --subnet A.B.C.0'
}
choose_dns() {
    # Not asked either. A split tunnel keeps the client's own DNS, so nothing is pushed.
    if (( SPLIT_TUNNEL )); then return 0; fi
    valid_dns "${DNS_LIST:-$DEFAULT_DNS}" || die "DNS must be one or two IPv4 addresses: $DNS_LIST"
}
choose_firewall() {
    # A firewall that is off, or not installed, needs nothing and is not asked about.
    local status
    command -v ufw >/dev/null || return 0
    status=$(ufw status 2>/dev/null || true)
    [[ $status == *'Status: active'* ]] || return 0
    UFW_ACTIVE=1
    if (( OPEN_UFW || ASSUME_YES )); then return 0; fi
    say
    say " ufw is active here. It would block the VPN unless it allows $(listen_text) and forwarding from tun0."
    say
    if [[ -n $PORT && -n $TCP_PORT ]]; then
        if confirm_choice 'Add those three rules?' 'No, I will handle ufw myself' 'Add the three rules' caution '' 2; then OPEN_UFW=1; fi
    elif confirm_choice 'Add those two rules?' 'No, I will handle ufw myself' 'Add the two rules' caution '' 2; then
        OPEN_UFW=1
    fi
}
plan_kernel() {
    # The plan shown to the user is apt's own simulation, not a guess.
    local free
    KERNEL_INSTALL=''
    KERNEL_PLAN=''
    # A container runs on the host's kernel; installing one here would do nothing.
    if in_container; then return 0; fi
    # A kernel that already has the module needs nothing: no large download and no reboot.
    if (( ! FORCE_KERNEL )) && modinfo -k "$(uname -r)" ovpn >/dev/null 2>&1; then KERNEL_READY=1; return 0; fi
    if dpkg-query -W -f='${Status}' "$KERNEL_PKG" 2>/dev/null | grep -q 'install ok installed'; then return 0; fi
    KERNEL_PLAN=$(apt_run -s --no-install-recommends install "$KERNEL_PKG" | new_packages) ||
        die "apt cannot install $KERNEL_PKG."
    [[ -n $KERNEL_PLAN ]] || die "apt planned nothing for $KERNEL_PKG."
    if grep -Eq '^(linux-firmware|xserver|x11|libx11|libgl|libwayland|wayland|mesa|gnome|kde)' <<<"$KERNEL_PLAN"; then
        die "The kernel would pull in firmware or graphics packages; stopping. Planned: ${KERNEL_PLAN//$'\n'/ }"
    fi
    free=$(df -Pk /boot 2>/dev/null | awk 'NR==2 {print $4}' || true)
    if [[ $free =~ ^[0-9]+$ ]] && (( free < MIN_BOOT_FREE_KB )); then
        die "/boot has only $((free / 1024)) MB free, too little for a new kernel. Remove old kernels first."
    fi
    KERNEL_INSTALL=$KERNEL_PKG
}
show_plan() {
    say
    section 'What this setup will do'
    kv Address "$HOST"
    kv "$(if [[ -n $PORT && -n $TCP_PORT ]]; then printf Ports; else printf Port; fi)" "$(ports_label)"
    kv Network "$VPN_NET/24 through $IFACE"
    if (( SPLIT_TUNNEL )); then
        kv Routing 'split tunnel: only the VPN network'
    else
        kv Routing 'full tunnel: all client IPv4 traffic'
        kv DNS "$DNS_LIST"
    fi
    say
    bullet 'Only IPv4 goes through the VPN. A client with its own IPv6 connection still uses it directly for IPv6.'
    bullet 'adds the OpenVPN project apt repository (stable channel) and installs openvpn, easy-rsa, nftables'
    if [[ -n $CERTBOT_FROM ]]; then bullet 'installs certbot, so temporary links can get a trusted certificate from Let'"'"'s Encrypt at once'; fi
    if in_container; then
        bullet 'this is a container, so it uses the host kernel; no kernel is installed and DCO depends on the host'
    elif (( KERNEL_READY )); then
        bullet 'the running kernel already has the ovpn module, so no kernel is installed'
    elif [[ -n $KERNEL_INSTALL ]]; then
        bullet "installs $KERNEL_PKG without recommended packages:"
        printf '      %s\n' "${KERNEL_PLAN//$'\n'/ }"
        bullet 'keeps the current kernel as a fallback; no automatic reboot'
    else
        bullet "$KERNEL_PKG is already installed"
    fi
    bullet "creates a new CA without a passphrase in $PKI, and a server certificate valid for 10 years"
    bullet "writes $SERVER_DIR/server.conf, enables IPv4 forwarding and adds NAT for the VPN only"
    if (( UFW_ACTIVE && OPEN_UFW )); then bullet "adds ufw rules for $(listen_text) and forwarding from tun0"; fi
    if (( UFW_ACTIVE && ! OPEN_UFW )); then bullet 'does not change ufw, which will block the VPN until you allow it'; fi
    info "These defaults, and more, can be changed later: darban $S_ARROW Settings $S_CRUMB Advanced."
    say
}
keep_or_claim() {
    # keep_or_claim <file>: records whether this setup created the file, or saved the one that was there.
    local file=$1 saved=$CONFIG_DIR/saved
    if grep -Eq "^apt_(added|saved) $file\$" "$MARKER"; then return 0; fi
    if [[ -e $file ]]; then
        install -d -m 700 "$saved"
        cp -a -- "$file" "$saved/${file##*/}"
        printf 'apt_saved %s\n' "$file" >>"$MARKER"
    else
        printf 'apt_added %s\n' "$file" >>"$MARKER"
    fi
}
add_repository() {
    local key
    key=$(mktemp)
    curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --max-time 60 -o "$key" https://swupdate.openvpn.net/repos/repo-public.gpg ||
        die 'Could not download the OpenVPN repository key.'
    grep -q 'BEGIN PGP PUBLIC KEY' "$key" || die 'The downloaded file is not a PGP public key.'
    install -d -m 755 "$(dirname -- "$APT_KEY")"
    # A file that was already here is kept aside, so a removal can put it back instead of deleting it.
    keep_or_claim "$APT_KEY"
    keep_or_claim "$APT_LIST"
    install -m 644 "$key" "$APT_KEY"
    rm -f -- "$key"
    write_apt_list
}
write_apt_list() {
    # The source file is written through a temp file and a rename. A file the owner changed after an earlier run is
    # kept with a warning: what this setup wrote is recorded as a hash, and a different file is not ours to replace.
    local line want have temp
    line=$(printf 'deb [arch=%s signed-by=%s] https://build.openvpn.net/debian/openvpn/stable %s main' "$ARCH" "$APT_KEY" "$REPO_SUITE")
    if [[ -f $APT_LIST ]]; then
        want=$(awk '$1=="apt_hash" {print $2}' "$MARKER" 2>/dev/null | tail -n 1) || want=''
        have=$(sha256sum -- "$APT_LIST" | awk '{print $1}') || have=''
        if [[ -n $want && -n $have && $want != "$have" ]]; then
            warn "$APT_LIST was changed after the setup wrote it, so it is kept as it is. Check that it names the OpenVPN repository: $line"
            return 0
        fi
    fi
    temp=$(mktemp "$APT_LIST.XXXXXX") || die "Could not make a temp file beside $APT_LIST."
    printf '%s\n' "$line" >"$temp" && chmod 644 "$temp" && sync -- "$temp" 2>/dev/null
    mv -f -- "$temp" "$APT_LIST" || { rm -f -- "$temp"; die "Could not write $APT_LIST."; }
    printf 'apt_hash %s\n' "$(sha256sum -- "$APT_LIST" | awk '{print $1}')" >>"$MARKER"
}
install_packages() {
    local version pkg planned
    timed 'apt update' apt_run -qq update
    planned=$(apt_run -s --no-install-recommends install openvpn easy-rsa nftables | new_packages) ||
        die 'apt cannot install the OpenVPN packages.'
    for pkg in $planned; do
        case $pkg in
            openvpn|easy-rsa|nftables)
                dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -q 'install ok installed' || printf 'package %s\n' "$pkg" >>"$MARKER" ;;
            *) printf 'dep %s\n' "$pkg" >>"$MARKER" ;;
        esac
    done
    # shellcheck disable=SC2086  # an empty KERNEL_INSTALL must add no argument
    timed 'apt install' apt_run -y -q --no-install-recommends install openvpn easy-rsa nftables $KERNEL_INSTALL
    version=$(openvpn --version | awk 'NR==1 {print $2}')
    case $version in
        2.[7-9]*|[3-9].*) ok "OpenVPN $version installed." ;;
        *) die "Expected OpenVPN 2.7 or newer from the OpenVPN repository, but got ${version:-nothing}." ;;
    esac
    if [[ $PROTO == both ]] && ! openvpn_both_ok; then
        die "UDP and TCP together need OpenVPN $OPENVPN_BOTH_MIN or newer; this server has $(openvpn_version_text). Use --proto udp or --proto tcp, or install a newer OpenVPN first."
    fi
    [[ -x $EASYRSA_BIN ]] || die "Easy-RSA is not at $EASYRSA_BIN."
}
links_can_be_trusted() { [[ $HOST != localhost ]] && ! { valid_ipv4 "$HOST" && is_private_ip "$HOST"; }; }
plan_certbot() {
    # Sets CERTBOT_FROM: snap or apt when this setup has a certbot to install, so its step is shown and counted, and
    # empty when it has not. An IP address needs certbot 5.3 or newer, from the snap.
    local candidate
    CERTBOT_FROM=''
    links_can_be_trusted || return 0
    if valid_ipv4 "$HOST"; then
        if [[ -x /snap/bin/certbot ]]; then return 0; fi
        # awk reads to the end: leaving early would kill apt-cache with SIGPIPE, which pipefail turns into
        # a failure, and errexit into a setup that stops without a word.
        candidate=$(apt-cache policy certbot 2>/dev/null | awk '$1=="Candidate:" && v == "" {v=$2} END {print v}') || candidate=''
        candidate=${candidate#*:}
        if [[ $candidate =~ ^[0-9.]+ && $(printf '%s\n5.3\n' "${BASH_REMATCH[0]}" | sort -V | head -n 1) == 5.3 ]]; then
            :
        else
            if command -v snap >/dev/null; then CERTBOT_FROM=snap; fi
            return 0
        fi
    fi
    if dpkg-query -W -f='${Status}' certbot 2>/dev/null | grep -q 'install ok installed'; then return 0; fi
    if apt_run -s --no-install-recommends install certbot >/dev/null 2>&1; then CERTBOT_FROM=apt; fi
}
certbot_step() {
    # certbot now, so the first link can get a trusted certificate at once. OpenVPN already runs, and nothing here
    # may stop the setup: called in a list, so errexit does not apply inside. The first link tries again.
    install_certbot_for_links && return 0
    warn 'certbot was not installed; the first link tries again.'
    STEP_WARNING='not installed now. The VPN works without it, and the first link tries again.'
}
install_certbot_for_links() {
    local pkg planned
    if [[ $CERTBOT_FROM == snap ]]; then
        # Recorded for removal only when this install put it here.
        timed 'certbot from the snap store' darban_snap_install_certbot "$MARKER" || return 1
        return 0
    fi
    planned=$(apt_run -s --no-install-recommends install certbot | new_packages) || return 1
    timed 'certbot from apt' apt_run -y -q --no-install-recommends install certbot || return 1
    for pkg in $planned; do
        if [[ $pkg == certbot ]]; then printf 'package certbot\n' >>"$MARKER"; else printf 'dep %s\n' "$pkg" >>"$MARKER"; fi
    done
}
create_pki() {
    # Nothing renews the server certificate automatically, so it gets a long life under a longer-lived CA.
    [[ -s $PKI/ca.crt ]] || {
        easyrsa init-pki
        EASYRSA_CA_EXPIRE=7300 EASYRSA_REQ_CN="Darban OpenVPN CA" easyrsa build-ca nopass
    }
    if [[ ! -s $PKI/issued/$SERVER_NAME.crt ]]; then
        # Easy-RSA refuses to start over from what an interrupted run left behind.
        rm -f -- "$PKI/reqs/$SERVER_NAME.req" "$PKI/private/$SERVER_NAME.key"
        EASYRSA_CERT_EXPIRE=3650 easyrsa build-server-full "$SERVER_NAME" nopass
    fi
    easyrsa gen-crl
    ok "CA and server certificate are ready in $PKI."
}
write_server_config() {
    local temp item listeners
    install -d -m 755 "$SERVER_DIR"
    # The stock unit hides /root from OpenVPN, so the server reads its own copies from here.
    install -m 644 "$PKI/ca.crt" "$SERVER_DIR/ca.crt"
    install -m 644 "$PKI/issued/$SERVER_NAME.crt" "$SERVER_DIR/server.crt"
    install -m 600 "$PKI/private/$SERVER_NAME.key" "$SERVER_DIR/server.key"
    install -m 644 "$PKI/crl.pem" "$SERVER_DIR/crl.pem"
    [[ -s $SERVER_DIR/tls-crypt.key ]] || openvpn --genkey secret "$SERVER_DIR/tls-crypt.key"
    chmod 600 "$SERVER_DIR/tls-crypt.key"
    # Before server.conf names it: OpenVPN does not run with a user that is not there.
    darban_openvpn_account_make || die 'The user of OpenVPN could not be made, so server.conf was not written.'
    temp=$(mktemp "$SERVER_DIR/.server-conf.XXXXXXXX")
    # All data ciphers are AEAD and nothing compresses, which keeps the connection eligible for DCO.
    # The three forms of listeners lib/darban/config.sh reads: one port and proto, or two local lines for both.
    case $PROTO in
        tcp) listeners=$(printf 'port %s\nproto tcp4-server' "$TCP_PORT") ;;
        both) listeners=$(printf 'local * %s udp\nlocal * %s tcp' "$PORT" "$TCP_PORT") ;;
        *) listeners=$(printf 'port %s\nproto udp4' "$PORT") ;;
    esac
    cat >"$temp" <<EOF
# Created by Darban OVPN server-setup.
$listeners
dev tun
topology subnet
server $VPN_NET 255.255.255.0
ca ca.crt
cert server.crt
key server.key
tls-crypt tls-crypt.key
crl-verify $SERVER_DIR/crl.pem
dh none
tls-version-min 1.2
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
keepalive 10 60
EOF
    # With a UDP listener, a client that stops ends its session at once; TCP has its own end.
    if [[ $PROTO != tcp ]]; then printf 'explicit-exit-notify 1\n' >>"$temp"; fi
    cat >>"$temp" <<EOF
persist-key
persist-tun
user $DARBAN_OPENVPN_NAME
group $DARBAN_OPENVPN_NAME
management /run/openvpn-server/darban.sock unix
verb 3
EOF
    if (( ! SPLIT_TUNNEL )); then
        printf 'push "redirect-gateway def1 bypass-dhcp"\n' >>"$temp"
        for item in $DNS_LIST; do printf 'push "dhcp-option DNS %s"\n' "$item" >>"$temp"; done
    fi
    chmod 644 "$temp"
    mv -f -- "$temp" "$SERVER_DIR/server.conf"
    ok "$SERVER_DIR/server.conf written."
}
write_tool_settings() {
    # The address clients connect to, and how to download profiles; an existing file is kept as is.
    local ssh_port ssh_host ssh_user
    printf '%s\n' "$HOST" >"$CONFIG_DIR/domain"
    chmod 600 "$CONFIG_DIR/domain"
    [[ ! -e $CONFIG_DIR/config ]] || return 0
    ssh_port=$( { sshd -T 2>/dev/null || true; } | awk '$1=="port" && p=="" {p=$2} END {print p}')
    ssh_host=$HOST
    if [[ -n $LOCAL_IP ]] && ! is_private_ip "$LOCAL_IP"; then ssh_host=$LOCAL_IP; fi
    # The person running this setup is the one who will download profiles.
    ssh_user=${SUDO_USER:-root}
    [[ $ssh_user =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || ssh_user=root
    printf 'DOWNLOAD_SSH_HOST=%s\nDOWNLOAD_SSH_PORT=%s\nDOWNLOAD_SSH_USER=%s\n' "$ssh_host" "${ssh_port:-22}" "$ssh_user" >"$CONFIG_DIR/config"
    chmod 600 "$CONFIG_DIR/config"
}
configure_network() {
    local rules
    printf 'net.ipv4.ip_forward=1\n' >"$SYSCTL_FILE"
    chmod 644 "$SYSCTL_FILE"
    sysctl -q -p "$SYSCTL_FILE"
    # One table of its own: nothing else in the host's firewall is touched.
    darban_nat_rules "$VPN_NET" "$IFACE" >"$CONFIG_DIR/nat.nft"
    chmod 600 "$CONFIG_DIR/nat.nft"
    cat >"$NAT_UNIT" <<EOF
[Unit]
Description=Darban OpenVPN NAT
After=network-pre.target
Before=$UNIT

[Service]
Type=oneshot
RemainAfterExit=true
ExecStart=/usr/sbin/nft -f $CONFIG_DIR/nat.nft
ExecStop=/usr/sbin/nft delete table ip darban

[Install]
WantedBy=multi-user.target
EOF
    chmod 644 "$NAT_UNIT"
    systemctl daemon-reload
    systemctl enable --now darban-nat.service >/dev/null
    ok "IPv4 forwarding and NAT through $IFACE are on."
    if (( UFW_ACTIVE && OPEN_UFW )); then
        # A rule that was already there stays the user's. Each new one is recorded before it is added, so a
        # removal knows about it even if adding the next one fails.
        rules=$(ufw status 2>/dev/null || true)
        if [[ -n $PORT ]] && ! grep -Eq "^$PORT/udp[[:space:]]" <<<"$rules"; then
            printf 'ufw_port %s tagged\n' "$PORT" >>"$MARKER"
            ufw allow "$PORT/udp" comment "$UFW_TAG" >/dev/null
        fi
        if [[ -n $TCP_PORT ]] && ! grep -Eq "^$TCP_PORT/tcp[[:space:]]" <<<"$rules"; then
            printf 'ufw_tcp_port %s tagged\n' "$TCP_PORT" >>"$MARKER"
            ufw allow "$TCP_PORT/tcp" comment "$UFW_TAG" >/dev/null
        fi
        if ! grep -Eq "on ${IFACE}[[:space:]].*ALLOW FWD.*on tun0" <<<"$rules"; then
            printf 'ufw_iface %s tagged\n' "$IFACE" >>"$MARKER"
            ufw route allow in on tun0 out on "$IFACE" comment "$UFW_TAG" >/dev/null
        fi
        ok 'ufw now allows the VPN.'
    fi
}
start_server() {
    local attempt
    printf 'ovpn\n' >"$MODULES_FILE"
    chmod 644 "$MODULES_FILE"
    # On the old kernel this module may not exist yet; OpenVPN then runs in user space until the reboot.
    modprobe ovpn 2>/dev/null || true
    systemctl enable openvpn-server@server.service >/dev/null
    systemctl restart "$UNIT" || die "OpenVPN did not start. Check: journalctl -u $UNIT -n 50 --no-pager"
    for attempt in 1 2 3 4 5; do
        if systemctl is-active --quiet "$UNIT" && { [[ -z $PORT ]] || port_busy "$PORT"; } && { [[ -z $TCP_PORT ]] || tcp_busy "$TCP_PORT"; }; then
            ok "OpenVPN is running and listening on $(listen_text)."
            return 0
        fi
        sleep 1
    done
    die "OpenVPN is not listening on $(listen_text). Check: journalctl -u $UNIT -n 50 --no-pager"
}
confirm_install() {
    while :; do
        say
        section 'Ready to install'
        kv Address "$HOST"
        kv "$(if [[ -n $PORT && -n $TCP_PORT ]]; then printf Ports; else printf Port; fi)" "$(ports_label)"
        say
        say ' Nothing is installed yet.'
        say
        choose_one 'Install this server?' 'Install now' 'Show details' 'Cancel' || return 1
        case $CHOSEN in
            1) return 0 ;;
            2) say; show_plan ;;
            *) return 1 ;;
        esac
    done
}
configure_server() {
    write_server_config
    write_tool_settings
    configure_network
}
finish() {
    local allows
    say
    # UDP only reads as it always did.
    if [[ -n $PORT && -z $TCP_PORT ]]; then ok "OpenVPN is running on UDP $PORT."; else ok "OpenVPN is running on $(listen_text)."; fi
    if (( UFW_ACTIVE && ! OPEN_UFW )); then
        allows=''
        if [[ -n $PORT ]]; then allows="ufw allow $PORT/udp"; fi
        if [[ -n $TCP_PORT ]]; then allows+="${allows:+, }ufw allow $TCP_PORT/tcp"; fi
        warn "ufw is active and was not changed. It needs: $allows, and: ufw route allow in on tun0 out on $IFACE"
    fi
}

HOST=''
PORT=''
PROTO=''
TCP_PORT=''
VPN_NET=''
DNS_LIST=''
SPLIT_TUNNEL=0
OPEN_UFW=0
UFW_ACTIVE=0
ASSUME_YES=0
FORCE_KERNEL=0
KERNEL_READY=0
RESUMING=0
RESUME_HOST=''
RESUME_PORT=''
RESUME_TCP=''
CHANGES_STARTED=0
CERTBOT_RUNNING=0
CERTBOT_FROM=''
STEP=0
STEP_COUNT=5
STEP_WARNING=''
ARCH=''
REPO_SUITE=''
KERNEL_PKG=''
IFACE=''
LOCAL_IP=''
while (( $# )); do
    case $1 in
        --host) (( $# >= 2 )) || die '--host needs a value.'; HOST=$2; shift 2 ;;
        --port) (( $# >= 2 )) || die '--port needs a value.'; PORT=$2; shift 2 ;;
        --proto) (( $# >= 2 )) || die '--proto needs a value.'; PROTO=${2,,}; shift 2 ;;
        --tcp-port) (( $# >= 2 )) || die '--tcp-port needs a value.'; TCP_PORT=$2; shift 2 ;;
        --subnet) (( $# >= 2 )) || die '--subnet needs a value.'; VPN_NET=$2; shift 2 ;;
        --dns) (( $# >= 2 )) || die '--dns needs a value.'; DNS_LIST=$2; shift 2 ;;
        --split-tunnel) SPLIT_TUNNEL=1; shift ;;
        --open-ufw) OPEN_UFW=1; shift ;;
        --install-kernel) FORCE_KERNEL=1; shift ;;
        --yes) ASSUME_YES=1; shift ;;
        *) printf 'Usage: server-setup.sh [--host NAME|IP] [--port N] [--proto udp|tcp|both] [--tcp-port N] [--subnet A.B.C.0] [--dns "IP [IP]"] [--split-tunnel] [--open-ufw] [--install-kernel] [--yes]\n' >&2; exit 2 ;;
    esac
done
# Kept so the end of the setup can always reach the terminal.
exec 3>&1 4>&2
trap on_exit EXIT
ui_init
check_options
check_system
: "${PROTO:=udp}"
choose_host
choose_port
choose_tcp_port
choose_subnet
choose_dns
choose_firewall
info "Checking this server${S_ELL}"
# Timed, but the log is written only after the answer: until then, Cancel leaves nothing behind.
CHECK_AT=$(date -u '+%H:%M:%S UTC')
CHECK_START=$SECONDS
apt_run -qq update >/dev/null
CHECK_SECONDS=$((SECONDS - CHECK_START))
plan_kernel
plan_certbot
if [[ -n $CERTBOT_FROM ]]; then STEP_COUNT=6; fi
if (( ASSUME_YES )); then
    say
    show_plan
elif ! confirm_install; then
    info 'Cancelled; nothing was changed.'
    exit 0
fi
install -d -m 711 "$CONFIG_DIR"
# The record remove-server.sh works from: only what this setup added is ever removed.
if [[ ! -e $MARKER ]]; then
    printf 'ip_forward_before %s\n' "$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo unknown)" >"$MARKER"
fi
# A profile folder that already holds files is not this setup's to delete later.
if [[ -d $OUT_DIR && -n $(ls -A -- "$OUT_DIR" 2>/dev/null) ]] && ! grep -qx out_dir_existed "$MARKER"; then
    printf 'out_dir_existed\n' >>"$MARKER"
fi
# The way back is in place before the first change, because the tool itself is installed only at the end.
install -d -m 700 "$TOOL_LIB"
install -m 700 setup/remove-server.sh setup/uninstall.sh "$TOOL_LIB/"
# They remove the user of OpenVPN with it.
install -m 600 lib/common.sh "$TOOL_LIB/common.sh"
CHANGES_STARTED=1
# A lost SSH connection must not stop apt half way; running the same command again shows where it stands.
trap '' HUP
if [[ -n $KERNEL_INSTALL ]]; then
    # shellcheck disable=SC2086  # one line per planned package
    printf 'kernel %s\n' $KERNEL_PLAN >>"$MARKER"
fi
say
: >>"$SETUP_LOG"
chmod 600 "$SETUP_LOG"
printf '== apt update while checking this server: started at %s\n== apt update while checking this server: %s s, exit 0\n' "$CHECK_AT" "$CHECK_SECONDS" >>"$SETUP_LOG"
run_step 'Preparing the system' add_repository
if [[ -n $KERNEL_INSTALL ]]; then
    run_step 'Installing OpenVPN and the kernel (can take a few minutes)' install_packages
else
    run_step 'Installing OpenVPN' install_packages
fi
run_step 'Creating the certificates' create_pki
run_step 'Configuring the server' configure_server
run_step 'Starting OpenVPN' start_server
# The server is complete here. certbot comes after it: the snap store can be slow or blocked, and the VPN does not wait
# for it. A setup stopped from now on is a finished one, never one to continue or undo.
printf 'setup_complete\n' >>"$MARKER"
CHANGES_STARTED=0
if [[ -n $CERTBOT_FROM ]]; then
    CERTBOT_RUNNING=1
    run_step 'Installing certbot for trusted links' certbot_step
    CERTBOT_RUNNING=0
fi
finish
