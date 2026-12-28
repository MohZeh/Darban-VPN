#!/usr/bin/env bash
# Installs or updates Darban OVPN from a published release, after verifying it.
#
#   sudo bash -c 'curl -fsSL https://github.com/MohZeh/Darban-VPN/releases/latest/download/get.sh | bash'
#   sudo bash -c 'curl ... | bash -s -- --version vX.Y.Z'
#   sudo bash -c 'curl ... | bash -s -- --yes --host vpn.example.com --port 1194'
#
# curl runs inside sudo on purpose. With "curl ... | sudo bash", sudo reads the pipe and, on Ubuntu, runs the
# command in a terminal of its own, so the keys pressed never reach the questions.
#
# All the work starts from the last line, so a partial download cannot run half of this script.
# The checksum comes from the same release, so it catches a damaged download, not a compromised account.
# A release has one archive for each architecture, darban-ovpn-amd64.tar.gz and darban-ovpn-arm64.tar.gz, and
# darban-ovpn.tar.gz with both, which the get.sh of v1.0 downloads, so an update from it still works. A release
# before v1.1 has only that one.
set -Eeuo pipefail
umask 077
REPO=MohZeh/Darban-VPN
ARCHIVE=darban-ovpn.tar.gz
SERVER_CONF=/etc/openvpn/server/server.conf
TOOL=/usr/local/sbin/darban
SETUP_RECORD=/etc/darban/.server-setup-started
INSTALL_RECORD=/usr/local/lib/darban/.installed
# The format of this server's data, and the library of the version installed now (lib/common.sh).
DATA_FORMAT_FILE=/var/lib/darban/data-format
LIBRARY=/usr/local/lib/darban/common.sh
# The release this copy belongs to. scripts/build-release.sh fills it in; empty means the latest release.
RELEASE_TAG=''
USAGE='Usage: get.sh [--version vX.Y.Z] [--host NAME|IP] [--port N] [--proto udp|tcp|both] [--tcp-port N] [--subnet A.B.C.0] [--dns "IP [IP]"] [--split-tunnel] [--open-ufw] [--install-kernel] [--yes]'
tag=''
base=''
work=''
setup_args=()
given_args=()

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
valid_version() { [[ $1 =~ ^[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc)\.[0-9]+)?$ ]]; }
version_is_newer() {
    # version_is_newer A B: true when A is newer. sort -V alone would put 1.0.0-rc.1 after 1.0.0.
    local a=$1 b=$2 base_a=${1%%-*} base_b=${2%%-*}
    [[ $a != "$b" ]] || return 1
    if [[ $base_a != "$base_b" ]]; then
        [[ $(printf '%s\n%s\n' "$base_a" "$base_b" | sort -V | tail -n 1) == "$base_a" ]]
        return
    fi
    # The same base: a final release is newer than any pre-release of it.
    if [[ $a == "$base_a" ]]; then return 0; fi
    if [[ $b == "$base_b" ]]; then return 1; fi
    [[ $(printf '%s\n%s\n' "$a" "$b" | sort -V | tail -n 1) == "$a" ]]
}
fetch() {
    # fetch <file> [missing]: with "missing", a file the release does not have returns 22 instead of stopping.
    local rc=0
    curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 2 --max-time 120 -o "$work/$1" "$base/$1" || rc=$?
    (( rc == 0 )) && return 0
    if (( rc == 22 )) && [[ ${2:-} == missing ]]; then return 22; fi
    # curl reports an HTTP error as 22: the server answered, and the file is not there.
    if (( rc == 22 )) && [[ -z $tag ]]; then
        die "No stable release is published yet. Choose a version from https://github.com/$REPO/releases and use: --version vX.Y.Z"
    fi
    if (( rc == 22 )); then die "Release $tag was not found: https://github.com/$REPO/releases"; fi
    die "Could not download $1 from $base. Check the internet connection of this server."
}
format_read_by() {
    # format_read_by <lib/common.sh of a version>: the highest data format it reads. One that names none, as every v1.0.x,
    # reads format 1 only. The same as darban_stored_data_format of lib/common.sh.
    local value=''
    if [[ -f $1 ]]; then value=$(awk -F= '$1 == "DARBAN_DATA_FORMAT" {print $2; exit}' "$1" 2>/dev/null) || value=''; fi
    if [[ $value =~ ^[0-9]{1,3}$ ]] && (( 10#$value >= 1 )); then printf '%d\n' "$((10#$value))"; else printf '1\n'; fi
}
data_refusal() {
    # data_refusal <version> <its lib/common.sh>: why it must not be installed over the data of this server; nothing when
    # it may. A server with no marker is of format 1. A damaged marker says nothing: the version installed now, which read
    # the data until today, answers for it, and when it does not either, the version is refused, with the way on. This
    # script runs alone, so it has its own copy of darban_data_refusal of lib/common.sh, in the same words.
    local have='' reads damaged=0
    reads=$(format_read_by "$2")
    [[ -e $DATA_FORMAT_FILE ]] || return 0
    IFS= read -r have 2>/dev/null <"$DATA_FORMAT_FILE" || true
    if [[ $have =~ ^[0-9]{1,3}$ ]] && (( 10#$have >= 1 )); then
        have=$((10#$have))
    else
        damaged=1
        have=$(format_read_by "$LIBRARY")
    fi
    if (( damaged && have == 1 )); then
        printf '%s\n' "$DATA_FORMAT_FILE is damaged, so it is not known whether v$1 can read the data of this server. Nothing was changed. If this server never had a version of Darban OVPN newer than v$1, remove that file and run the same command again. If it had one, remove that file and install that version instead."
    elif (( have > reads )); then
        printf '%s\n' "v$1 cannot read the data of this server, which a newer version of Darban OVPN keeps (data format $have; v$1 reads up to $reads). It would lose the names of clients, and the users and their profiles. Nothing was changed. Install the version this server had, or a newer one. To use v$1 anyway, first bring back a snapshot of the whole server from when it had v$1."
    fi
}
needs_server_setup() {
    # A setup that stopped half way continues; a server with the tool already installed is never touched.
    [[ -e $SERVER_CONF ]] || return 0
    [[ -e $SETUP_RECORD && ! -e $TOOL ]] && ! grep -qx setup_complete "$SETUP_RECORD"
}
run_server_setup() {
    local script=$1
    [[ -f $script ]] || die 'The archive has no setup/server-setup.sh; nothing was installed.'
    if [[ -t 0 ]]; then
        bash "$script" "${setup_args[@]}"
    elif [[ " ${setup_args[*]} " == *' --yes '* ]]; then
        bash "$script" "${setup_args[@]}" </dev/null
    elif { : </dev/tty; } 2>/dev/null; then
        # Started from a pipe: the questions must read the terminal, not the rest of the pipe.
        bash "$script" "${setup_args[@]}" </dev/tty
    else
        die "There is no terminal to answer the setup questions. Connect with a normal SSH session, or give the answers: sudo bash -c 'curl ... | bash -s -- --yes --host YOUR_ADDRESS --port 1194'"
    fi
}
keys_cannot_reach_setup() {
    # keys_cannot_reach_setup PROC PID: true when PID runs under "curl ... | sudo bash" and that sudo gave it a
    # terminal of its own (use_pty, the Ubuntu default): sudo then reads the pipe and never passes on the keys,
    # so the first question would wait forever. Without use_pty both share one terminal, and the keys arrive.
    local proc=$1 pid=$2 top='' stat name own_tty='' top_tty=''
    local -a fields
    while [[ $pid =~ ^[0-9]+$ ]] && (( pid > 1 )); do
        stat=$(cat "$proc/$pid/stat" 2>/dev/null) || return 1
        read -r -a fields <<<"${stat##*) }"
        [[ -n $own_tty ]] || own_tty=${fields[4]}
        name=$(cat "$proc/$pid/comm" 2>/dev/null) || name=''
        # The nearest sudo: with use_pty it runs as two processes, and the outer one holds the user's input.
        if [[ $name == sudo || $name == sudo-rs || $name == sudo.ws ]]; then
            top=$pid top_tty=${fields[4]}
        elif [[ -n $top ]]; then
            break
        fi
        pid=${fields[1]}
    done
    [[ -n $top && $(readlink "$proc/$top/fd/0" 2>/dev/null) == pipe:* && $top_tty != "$own_tty" ]]
}
right_command() {
    # The form that works, with this copy's own address and the options it was given.
    local url=https://github.com/$REPO/releases/latest/download/get.sh arg
    if [[ -n $RELEASE_TAG ]]; then url=https://github.com/$REPO/releases/download/$RELEASE_TAG/get.sh; fi
    for arg in "${given_args[@]}"; do
        [[ $arg =~ ^[A-Za-z0-9._:/=-]+$ ]] || { printf "sudo bash -c 'curl -fsSL %s | bash -s -- OPTIONS'\n" "$url"; return 0; }
    done
    if (( ${#given_args[@]} )); then
        printf "sudo bash -c 'curl -fsSL %s | bash -s -- %s'\n" "$url" "${given_args[*]}"
    else
        printf "sudo bash -c 'curl -fsSL %s | bash'\n" "$url"
    fi
}
welcome() {
    # The next steps of a new server, and the offer to create its first client.
    if [[ " ${setup_args[*]} " == *' --yes '* ]]; then
        "$TOOL" welcome </dev/null
    elif [[ -t 0 ]]; then
        "$TOOL" welcome
    elif { : </dev/tty; } 2>/dev/null; then
        "$TOOL" welcome </dev/tty
    else
        "$TOOL" welcome </dev/null
    fi
}
main() {
    local requested='' version installed='' expected new_server=0 arch refusal doing
    given_args=("$@")
    while (( $# )); do
        case $1 in
            --version) (( $# >= 2 )) || die "$USAGE"; requested=$2; shift 2 ;;
            --host|--port|--proto|--tcp-port|--subnet|--dns) (( $# >= 2 )) || die "$USAGE"; setup_args+=("$1" "$2"); shift 2 ;;
            --split-tunnel|--open-ufw|--install-kernel|--yes) setup_args+=("$1"); shift ;;
            *) die "$USAGE" ;;
        esac
    done
    tag=${requested:-$RELEASE_TAG}
    if [[ -n $tag && ! $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc)\.[0-9]+)?$ ]]; then die "Not a release version: $tag"; fi
    [[ $EUID == 0 ]] || die 'Run with sudo/root.'
    local cmd
    for cmd in curl tar sha256sum mktemp grep sort awk dpkg; do
        command -v "$cmd" >/dev/null || die "Missing dependency: $cmd"
    done
    arch=$(dpkg --print-architecture)
    case $arch in
        amd64|arm64) ARCHIVE=darban-ovpn-$arch.tar.gz ;;
        *) die "Darban OVPN runs on amd64 and arm64 servers; this one is ${arch//[^[:alnum:]_.-]/?}. Nothing was downloaded." ;;
    esac
    # Before anything is downloaded: a new server asks questions, and this form could never take the answers.
    if [[ ! -t 0 && " ${setup_args[*]} " != *' --yes '* ]] && needs_server_setup && keys_cannot_reach_setup /proc "$$"; then
        printf 'ERROR: Started as "curl ... | sudo bash", sudo keeps the keys you press from the setup questions. Nothing was installed. Run this instead:\n\n  %s\n' "$(right_command)" >&2
        exit 1
    fi
    if [[ -n $tag ]]; then
        base=https://github.com/$REPO/releases/download/$tag
    else
        base=https://github.com/$REPO/releases/latest/download
    fi

    work=$(mktemp -d)
    trap 'rm -rf -- "$work"' EXIT

    printf 'Downloading %s...\n' "${tag:-the latest release}"
    if ! fetch "$ARCHIVE" missing; then
        ARCHIVE=darban-ovpn.tar.gz
        fetch "$ARCHIVE"
    fi
    fetch SHA256SUMS
    # Exactly one line must describe the archive; nothing is unpacked or run before it matches.
    expected=$(grep -E "^[0-9a-f]{64}  $ARCHIVE\$" "$work/SHA256SUMS" || true)
    [[ -n $expected && $(wc -l <<<"$expected") == 1 ]] || die 'SHA256SUMS has no single entry for the archive; nothing was installed.'
    (cd "$work" && sha256sum --quiet -c - <<<"$expected") || die 'Checksum mismatch; nothing was installed.'
    printf 'Checksum verified.\n'

    mkdir "$work/release"
    tar --no-same-owner -xzf "$work/$ARCHIVE" -C "$work/release"
    [[ -f $work/release/setup/install.sh ]] || die 'The archive has no setup/install.sh; nothing was installed.'
    version=$(cat "$work/release/VERSION" 2>/dev/null || true)
    valid_version "$version" || die 'The archive does not state a valid version; nothing was installed.'

    # Before the server setup or anything else is written; setup/install.sh asks again, but the one of an older release
    # does not.
    refusal=$(data_refusal "$version" "$work/release/lib/common.sh")
    if [[ -e $TOOL ]]; then installed=$("$TOOL" version 2>/dev/null || true); fi
    if ! valid_version "$installed"; then
        if [[ -e $TOOL ]]; then doing="Updating Darban OVPN to v$version"; else doing="Installing Darban OVPN v$version"; fi
    elif [[ $installed == "$version" ]]; then
        if [[ -n $requested ]]; then
            doing="Installing Darban OVPN v$version again"
        elif [[ $(cat "$INSTALL_RECORD" 2>/dev/null) == "$version" ]]; then
            printf 'Darban OVPN v%s is already up to date. Nothing was changed.\n' "$installed"
            return 0
        else
            # The last install stopped before its end, so it is done again.
            doing="Repairing the installation of Darban OVPN v$version"
        fi
    elif version_is_newer "$version" "$installed"; then
        doing="Updating Darban OVPN from v$installed to v$version"
    else
        if [[ -z $requested ]]; then
            printf 'Darban OVPN v%s is newer than v%s. Nothing was changed.' "$installed" "$version"
            if [[ -z $refusal ]]; then printf ' To go back to that version, use: --version v%s' "$version"; fi
            printf '\n'
            return 0
        fi
        doing="Going back from Darban OVPN v$installed to v$version"
    fi
    [[ -z $refusal ]] || die "$refusal"
    printf '%s\n' "$doing"

    if needs_server_setup; then
        run_server_setup "$work/release/setup/server-setup.sh"
        # A cancelled setup leaves no finished server, and the installer has nothing to manage.
        if needs_server_setup; then return 0; fi
        new_server=1
    fi
    bash "$work/release/setup/install.sh" </dev/null
    if (( new_server )); then welcome; fi
}
main "$@"
