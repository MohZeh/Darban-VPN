#!/usr/bin/env bash
# The commands without the menu (G7, #111): darban user, darban profile and darban expiring, and the JSON of darban list
# and darban status. Each command that changes something is the same action the menu runs, an act_ function; this file only
# reads the command line, finds the user or the profile, and says what the action did. Nothing here asks a question or
# reads the terminal, and nothing here writes JSON: darban-core makes it (internal/clijson) from the records the actions
# write, as docs/design/actions-and-screens.md describes.
#
# The exit status of a command that changes something (documented in docs/en/usage.md):
#   0  it did what was asked
#   1  it failed: nothing was changed, or the action could not finish; the reason is printed (JSON: "failed", with a reason)
#   2  usage: a missing or wrong argument, or no --yes where one is needed; nothing was read and nothing was changed
#   3  partial: some of it was done and some was not (JSON: "partial", with a record of kind "partial" that says which)
# A half-done result is never 0. Every action checks all its preconditions again under the CA lock, and reads the current
# value of whatever it changes itself under the lock: the command line gives only what is to be done, never what is now.
# A part of bin/darban, which sources it after lib/darban/paths.sh and lib/darban/config.sh.

cli_usage() {
    cat <<'EOF'
Usage: darban user create NAME [--plan ID] [--volume BYTES] [--days N] [--reset never|30d] [--start first|created]
                               [--profile-name NAME] [--reference TEXT] [--caller CALLER]
       darban user rename USER NAME
       darban user add-days USER DAYS [--reference TEXT] [--caller CALLER]
       darban user set-days USER DAYS [--if-version N] [--caller CALLER]
       darban user set-start USER first|created|DATE|SECONDS [--if-version N] [--caller CALLER]
       darban user add-volume USER BYTES [--reference TEXT] [--caller CALLER]
       darban user set-volume USER BYTES [--if-version N] [--caller CALLER]
       darban user set-reset USER never|30d [--if-version N] [--caller CALLER]
       darban user addon USER PLAN [--reference TEXT] [--caller CALLER]
       darban user renew USER [--plan ID] [--volume BYTES] [--days N] [--reset never|30d] [--start first|created]
                              [--remaining fresh|add] [--reference TEXT] [--if-version N] [--caller CALLER]
       darban user suspend USER
       darban user resume USER
       darban user delete USER --yes [--if-version N] [--caller CALLER]
       darban batch suspend USER...
       darban batch resume USER...
       darban batch add-days --days N USER...
       darban batch add-volume --volume BYTES USER...
       darban profile add USER [NAME] [--caller CALLER]
       darban profile rename PROFILE NAME [--user USER]
       darban profile revoke PROFILE --yes [--user USER]
       darban profile remove PROFILE --yes [--user USER]
       darban profile share PROFILE [--protocol auto|udp|tcp] [--user USER]
       darban profile download PROFILE [--protocol auto|udp|tcp] [--user USER] --json
       darban profile link PROFILE [--protocol auto|udp|tcp] [--lifetime SECONDS] [--user USER]
       darban profile end-link LINK
       darban expiring [--days N]
       darban backup set-key KEY [--caller CALLER]
       darban backup preview UPLOAD --ca-fingerprint SHA256
       darban crl fix
       darban update list
       darban programs access [off|local|remote]
       darban programs list
       darban programs show PROGRAM
       darban programs add NAME [--kind service|console] [--scopes SCOPE,...] [--reach own|all] [--max-users N]
       darban programs set-access PROGRAM [--scopes SCOPE,...] [--reach own|all] [--max-users N]
       darban programs new-key PROGRAM --yes
       darban programs disable PROGRAM
       darban programs enable PROGRAM
       darban programs remove PROGRAM --yes
       darban programs ssh-add PROGRAM < KEY.pub
       darban programs ssh-list [PROGRAM]
       darban programs ssh-remove PROGRAM FINGERPRINT
Add --json to any of them for one JSON document instead of text (also: darban list --json, darban status --json).
USER is a user's ID, or its name when exactly one user has it; PROFILE is a profile's ID, or, with --user, its name in that
user's profiles. Revoking and removing a profile are permanent, so they need --yes.
Suspending a user refuses all their profiles at connect, ends their sessions and removes their open links, and revokes
nothing; resuming lets the profiles that are not revoked connect again, and brings no link back.
Deleting a user is permanent, so it needs --yes: every certificate of the user is revoked, their sessions, links and files on
this server go, and the user is in no list any more. When it stops half way, the user stays listed, and the same command
finishes it. A profile whose certificate cannot be revoked here and may still connect stops it before anything is changed.
The days of a user count from the first connection, from when the user was made, or from a time: a DATE such as 2027-01-31 (UTC),
or SECONDS since 1970. set-days 0 is no time limit. When the days end, the user is refused as a suspended one is, within five
minutes, and nothing is revoked; more days, or a later start, let the same profiles connect again at once.
The volume of a user is what all their profiles download and upload together, as OpenVPN counts it. set-volume 0 is no volume
limit, and the first limit counts from then on. When the volume is used up, the user is refused as one whose days ended, within five
minutes. With set-reset 30d the count starts again every 30 days from the user's start, and the same profiles connect again.
"user renew" gives new days and a new volume, and the count of the volume starts again: from a base plan as it is now, or with
both --volume and --days, which also win over a plan's. --start created counts the days from now. --remaining says what becomes
of the days and the volume that are left: fresh, they are lost, or add, they are added, the volume for the first period only;
without it the server's setting renew_remaining holds. A user whose days are over has nothing left. No profile is made or revoked.
A group is 1 to 50 users, each by ID and once, under one lock; each user has a result of its own, and the exit status is 3 when
any of them is not done.
KEY is the public key the next backups are locked with, as age-keygen prints it: age1 and 58 more characters. The private
key stays on your own computer. "crl fix" publishes the blocklist again and finishes a revocation that stopped half way, as
darban repair-crl does, and asks nothing.
"backup preview" is for the machine interface: it checks the opened backup it uploaded, by its ID, as a restore would, says
what would be put back, and changes nothing. For a file on this server: darban restore --check.
"profile download" is for the machine interface: the whole profile, with its private key, in the JSON document only, so
it needs --json. It keeps nothing on the server and makes no share: to keep a file, use "profile share".
"update list" says which version is installed, which newer one the official release offers, and which one an update kept for
going back. It asks GitHub at most once an hour, and installs nothing: for that, darban update.
TEXT is a reference of your own, 1 to 64 letters, digits and . _ : -, that makes the command act once: the same command
again with it changes nothing and succeeds, and any other command with it is refused.
"programs access" says how programs may connect, or sets it: off, none can (the state after an install); local, a
program on this server connects to the socket /run/darban/api.sock as an account in the group darban-api; remote, as local,
and a program on another server connects over SSH as the account darban-api, with an SSH key given to it by root
(darban programs ssh-add). Root's only: no request of the machine interface changes it.
PROGRAM is a program's ID, or its name. "programs add" makes a program with safe defaults: a service, with the reach own
(only the users it makes), the scopes read and manage, and no cap on its active users; --kind console makes a console,
through which persons sign in. SCOPE is read, manage, settings, network or admin. Its key is printed once, and is kept
nowhere: copy it into the program. "set-access" changes only what it is given; --max-users 0 is no cap. "new-key" makes
the old key useless at once and ends the sessions opened through a console with it, and "remove" takes the program away
for good: its users stay, as the server's own. Both need --yes. "ssh-add" reads the line of an SSH public key (a .pub
file) on standard input: the program connects with it over SSH while the access is remote. The programs are root's
only: no request of the machine interface reaches these commands.
CALLER is for the machine interface: who asked, checked again as it checked them: root (the default), person:ID or
program:ID.
Exit status: 0 done, 1 failed, 2 usage, 3 done in part: the record "partial" says what is left.
EOF
}
cli_bad() {
    # cli_bad <what is wrong>: says so and how the command is used, on standard error.
    printf 'ERROR: %s\n\n' "$1" >&2
    cli_usage >&2
}
cli_allow() {
    # cli_allow <option>...: fails when an option other than these was given; CLI_GIVEN lists the ones that were.
    local given allowed
    for given in $CLI_GIVEN; do
        for allowed in "$@"; do if [[ $given == "$allowed" ]]; then continue 2; fi; done
        cli_bad "$CLI_COMMAND does not take --$given."
        return 1
    done
}
cli_parse() {
    # cli_parse <user|profile|batch|backup|crl|update|programs|expiring> [argument]...: reads the command line into CLI_COMMAND (words, as
    # the JSON says it),
    # CLI_REF, CLI_NAME, CLI_NUMBER, CLI_USER_REF, CLI_PLAN, CLI_VOLUME, CLI_DAYS, CLI_RESET, CLI_START, CLI_PROTOCOL,
    # CLI_PROFILE_NAME, CLI_CALLER, CLI_REFERENCE, CLI_DIGEST, CLI_ADDON, CLI_REMAINING, CLI_FINGERPRINT, CLI_JSON and CLI_YES. Before anything is read or changed: says what is wrong, with the usage, and returns 2.
    local group=$1 verb='' arg value
    local -a words=()
    shift
    case ${1:-} in -h|--help|help) cli_usage; exit 0 ;; esac
    CLI_JSON=0 CLI_YES=0 CLI_PLAN='' CLI_VOLUME='' CLI_DAYS='' CLI_RESET='' CLI_START='' CLI_PROTOCOL=auto CLI_USER_REF=''
    CLI_LIFETIME='' CLI_PROFILE_NAME='' CLI_CALLER='' CLI_REFERENCE='' CLI_DIGEST='' CLI_ADDON='' CLI_FINGERPRINT=''
    CLI_REF='' CLI_NAME='' CLI_NUMBER='' CLI_GIVEN='' CLI_COMMAND=$group CLI_IDS=()
    CLI_KIND='' CLI_SCOPES='' CLI_REACH='' CLI_MAX_USERS='' CLI_IF_VERSION='' CLI_REMAINING=''
    if [[ $group != expiring ]]; then
        verb=${1:-}
        if (( $# )); then shift; fi
        CLI_COMMAND="$group $verb"
    fi
    while (( $# )); do
        arg=$1
        shift
        case $arg in
            --json) CLI_JSON=1 ;;
            --yes) CLI_YES=1 ;;
            --plan|--volume|--days|--reset|--start|--protocol|--user|--lifetime|--profile-name|--caller|--reference|--digest|--ca-fingerprint|--kind|--scopes|--reach|--max-users|--if-version|--remaining)
                if (( ! $# )); then cli_bad "$arg needs a value."; return 2; fi
                value=$1
                shift
                CLI_GIVEN+=" ${arg#--}"
                case $arg in
                    --plan) CLI_PLAN=$value ;;
                    --volume) CLI_VOLUME=$value ;;
                    --days) CLI_DAYS=$value ;;
                    --reset) CLI_RESET=$value ;;
                    --start) CLI_START=$value ;;
                    --protocol) CLI_PROTOCOL=$value ;;
                    --user) CLI_USER_REF=$value ;;
                    --lifetime) CLI_LIFETIME=$value ;;
                    --profile-name) CLI_PROFILE_NAME=$value ;;
                    --caller) CLI_CALLER=$value ;;
                    --reference) CLI_REFERENCE=$value ;;
                    --digest) CLI_DIGEST=$value ;;
                    --ca-fingerprint) CLI_FINGERPRINT=$value ;;
                    --kind) CLI_KIND=$value ;;
                    --scopes) CLI_SCOPES=$value ;;
                    --reach) CLI_REACH=$value ;;
                    --max-users) CLI_MAX_USERS=$value ;;
                    --if-version) CLI_IF_VERSION=$value ;;
                    --remaining) CLI_REMAINING=$value ;;
                esac ;;
            --) words+=("$@"); break ;;
            -*) cli_bad "Unknown option: $(safe_text "$arg")"; return 2 ;;
            *) words+=("$arg") ;;
        esac
    done
    if [[ $CLI_PLAN != '' && ! $CLI_PLAN =~ ^[0-9a-f]{32}$ ]]; then cli_bad '--plan is a plan ID: 32 hexadecimal digits.'; return 2; fi
    if [[ $CLI_VOLUME != '' && ! $CLI_VOLUME =~ ^[0-9]{1,19}$ ]]; then cli_bad '--volume is a number of bytes.'; return 2; fi
    if [[ $CLI_DAYS != '' && ! $CLI_DAYS =~ ^[0-9]{1,6}$ ]]; then cli_bad '--days is a number of days.'; return 2; fi
    if [[ $CLI_RESET != '' && $CLI_RESET != never && $CLI_RESET != 30d ]]; then cli_bad '--reset is never or 30d.'; return 2; fi
    if [[ $CLI_START != '' && $CLI_START != first && $CLI_START != created ]]; then cli_bad '--start is first or created.'; return 2; fi
    if [[ "$CLI_GIVEN " == *' if-version '* && ! $CLI_IF_VERSION =~ ^[1-9][0-9]{0,17}$ ]]; then cli_bad '--if-version is the version of the user, a number.'; return 2; fi
    case $CLI_PROTOCOL in auto|udp|tcp) ;; *) cli_bad '--protocol is auto, udp or tcp.'; return 2 ;; esac
    if [[ $CLI_CALLER != '' && ! $CLI_CALLER =~ ^(root|(person|program):[0-9a-f]{32})$ ]]; then
        cli_bad '--caller is root, person:ID or program:ID.'; return 2
    fi
    # What a reference may be, and whether it was used, darban-core says. One that came out empty is no command without.
    if [[ "$CLI_GIVEN " == *' reference '* && -z $CLI_REFERENCE ]]; then cli_bad '--reference needs a text.'; return 2; fi
    # --digest is for the machine interface alone: the digest of the whole request, whose further profiles come later.
    if [[ "$CLI_GIVEN " == *' digest '* ]] && [[ -z $CLI_REFERENCE || ! $CLI_DIGEST =~ ^[0-9a-f]{64}$ ]]; then
        cli_bad '--digest is 64 hexadecimal digits, and goes with --reference.'; return 2
    fi
    if [[ -n $CLI_LIFETIME ]]; then
        if [[ ! $CLI_LIFETIME =~ ^[0-9]{1,6}$ ]] || (( 10#$CLI_LIFETIME < 60 || 10#$CLI_LIFETIME > 604800 )); then
            cli_bad '--lifetime is a number of seconds, from 60 to 604800 (7 days).'; return 2
        fi
        CLI_LIFETIME=$(( 10#$CLI_LIFETIME ))
    fi
    case $CLI_COMMAND in
        'user create')
            cli_allow plan volume days reset start profile-name caller reference digest || return 2
            (( ${#words[@]} == 1 )) || { cli_bad 'user create takes the name of the user.'; return 2; }
            CLI_NAME=${words[0]} ;;
        'user rename')
            cli_allow || return 2
            (( ${#words[@]} == 2 )) || { cli_bad 'user rename takes the user and the new name.'; return 2; }
            CLI_REF=${words[0]} CLI_NAME=${words[1]} ;;
        'user addon')
            cli_allow caller reference || return 2
            (( ${#words[@]} == 2 )) || { cli_bad 'user addon takes the user and the add-on plan.'; return 2; }
            [[ ${words[1]} =~ ^[0-9a-f]{32}$ ]] || { cli_bad 'The add-on is a plan ID: 32 hexadecimal digits.'; return 2; }
            CLI_REF=${words[0]} CLI_ADDON=${words[1]} ;;
        'user renew')
            cli_allow plan volume days reset start remaining reference if-version caller || return 2
            (( ${#words[@]} == 1 )) || { cli_bad 'user renew takes the user.'; return 2; }
            if [[ -z $CLI_PLAN ]] && [[ -z $CLI_VOLUME || -z $CLI_DAYS ]]; then cli_bad 'user renew needs --plan, or both --volume and --days (0 for no limit).'; return 2; fi
            if [[ "$CLI_GIVEN " == *' remaining '* && $CLI_REMAINING != fresh && $CLI_REMAINING != add ]]; then cli_bad '--remaining is fresh or add.'; return 2; fi
            CLI_REF=${words[0]} ;;
        'user suspend'|'user resume')
            cli_allow || return 2
            (( ${#words[@]} == 1 )) || { cli_bad "$CLI_COMMAND takes the user."; return 2; }
            CLI_REF=${words[0]} ;;
        'user delete')
            cli_allow if-version caller || return 2
            (( ${#words[@]} == 1 )) || { cli_bad 'user delete takes the user.'; return 2; }
            CLI_REF=${words[0]}
            if (( ! CLI_YES )); then cli_bad 'user delete is permanent: nothing was changed. Say --yes to do it.'; return 2; fi ;;
        'batch suspend'|'batch resume'|'batch add-days'|'batch add-volume')
            case $CLI_COMMAND in
                'batch add-days') cli_allow days || return 2
                    if [[ -z $CLI_DAYS ]] || (( 10#$CLI_DAYS < 1 || 10#$CLI_DAYS > 36500 )); then cli_bad 'batch add-days needs --days, from 1 to 36500.'; return 2; fi
                    CLI_NUMBER=$(( 10#$CLI_DAYS )) ;;
                'batch add-volume') cli_allow volume || return 2
                    if [[ -z $CLI_VOLUME ]] || [[ $CLI_VOLUME =~ ^0+$ ]]; then cli_bad 'batch add-volume needs --volume, a number of bytes above 0.'; return 2; fi
                    CLI_NUMBER=$CLI_VOLUME ;;
                *) cli_allow || return 2 ;;
            esac
            if (( ${#words[@]} < 1 || ${#words[@]} > 50 )); then cli_bad "$CLI_COMMAND takes 1 to 50 users."; return 2; fi
            for arg in "${words[@]}"; do
                [[ $arg =~ ^[0-9a-f]{32}$ ]] || { cli_bad "$CLI_COMMAND takes users by ID: 32 hexadecimal digits."; return 2; }
            done
            if (( $(printf '%s\n' "${words[@]}" | sort -u | wc -l) != ${#words[@]} )); then cli_bad "$CLI_COMMAND takes each user once."; return 2; fi
            CLI_IDS=("${words[@]}") ;;
        'user add-days'|'user add-volume')
            cli_allow caller reference || return 2
            (( ${#words[@]} == 2 )) || { cli_bad "$CLI_COMMAND takes the user and a number."; return 2; }
            if [[ ! ${words[1]} =~ ^[0-9]{1,19}$ || ${words[1]} =~ ^0+$ ]]; then cli_bad "$CLI_COMMAND adds a number above 0."; return 2; fi
            CLI_REF=${words[0]} CLI_NUMBER=${words[1]} ;;
        'user set-days')
            cli_allow caller if-version || return 2
            (( ${#words[@]} == 2 )) || { cli_bad 'user set-days takes the user and the days, 0 for no time limit.'; return 2; }
            if [[ ! ${words[1]} =~ ^[0-9]{1,6}$ ]] || (( 10#${words[1]} > 36500 )); then cli_bad 'user set-days takes 0 to 36500 days.'; return 2; fi
            CLI_REF=${words[0]} CLI_NUMBER=$(( 10#${words[1]} )) ;;
        'user set-volume')
            cli_allow caller if-version || return 2
            (( ${#words[@]} == 2 )) || { cli_bad 'user set-volume takes the user and the bytes, 0 for no volume limit.'; return 2; }
            if [[ ! ${words[1]} =~ ^[0-9]{1,19}$ ]]; then cli_bad 'user set-volume takes a number of bytes, 0 for no volume limit.'; return 2; fi
            CLI_REF=${words[0]} CLI_NUMBER=${words[1]} ;;
        'user set-reset')
            cli_allow caller if-version || return 2
            (( ${#words[@]} == 2 )) || { cli_bad 'user set-reset takes the user, and never or 30d.'; return 2; }
            case ${words[1]} in never|30d) ;; *) cli_bad 'The volume starts again never, or every 30d.'; return 2 ;; esac
            CLI_REF=${words[0]} CLI_RESET=${words[1]} ;;
        'user set-start')
            cli_allow caller if-version || return 2
            (( ${#words[@]} == 2 )) || { cli_bad 'user set-start takes the user, and first, created, a date or a time.'; return 2; }
            CLI_REF=${words[0]} CLI_START=${words[1]}
            if [[ $CLI_START =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then CLI_START=$(date -u -d "$CLI_START" +%s 2>/dev/null) || CLI_START=''; fi
            if [[ ! $CLI_START =~ ^(first|created|[1-9][0-9]{0,11})$ ]]; then
                cli_bad 'The start is first, created, a date such as 2027-01-31 (UTC), or seconds since 1970.'; return 2
            fi ;;
        'profile add')
            cli_allow caller || return 2
            (( ${#words[@]} == 1 || ${#words[@]} == 2 )) || { cli_bad 'profile add takes the user, and a name for the profile.'; return 2; }
            CLI_REF=${words[0]} CLI_NAME=${words[1]:-} ;;
        'profile rename')
            cli_allow user || return 2
            (( ${#words[@]} == 2 )) || { cli_bad 'profile rename takes the profile and the new name.'; return 2; }
            CLI_REF=${words[0]} CLI_NAME=${words[1]} ;;
        'profile revoke'|'profile remove')
            cli_allow user || return 2
            (( ${#words[@]} == 1 )) || { cli_bad "$CLI_COMMAND takes the profile."; return 2; }
            CLI_REF=${words[0]}
            if (( ! CLI_YES )); then cli_bad "$CLI_COMMAND is permanent: nothing was changed. Say --yes to do it."; return 2; fi ;;
        'profile share')
            cli_allow user protocol || return 2
            (( ${#words[@]} == 1 )) || { cli_bad 'profile share takes the profile.'; return 2; }
            CLI_REF=${words[0]} ;;
        'profile download')
            cli_allow user protocol || return 2
            (( ${#words[@]} == 1 )) || { cli_bad 'profile download takes the profile.'; return 2; }
            CLI_REF=${words[0]}
            if (( ! CLI_JSON )); then cli_bad 'profile download would print a private key on the screen: it needs --json, for the machine interface.'; return 2; fi ;;
        'profile link')
            cli_allow user protocol lifetime || return 2
            (( ${#words[@]} == 1 )) || { cli_bad 'profile link takes the profile.'; return 2; }
            CLI_REF=${words[0]} ;;
        'profile end-link')
            cli_allow || return 2
            (( ${#words[@]} == 1 )) || { cli_bad 'profile end-link takes the ID of the link.'; return 2; }
            CLI_REF=${words[0]} ;;
        'backup set-key')
            cli_allow caller || return 2
            (( ${#words[@]} == 1 )) || { cli_bad 'backup set-key takes the public key.'; return 2; }
            # The word is not repeated: it may be the private key, pasted by mistake.
            valid_age_key "${words[0]}" || { cli_bad 'backup set-key takes a public key of age: age1 and 58 more letters and digits. Never give the private key.'; return 2; }
            case $CLI_CALLER in ''|root|person:*) ;; *) cli_bad 'The backup key is set by root or a person.'; return 2 ;; esac
            CLI_REF=${words[0]} ;;
        'backup preview')
            cli_allow ca-fingerprint || return 2
            [[ ${#words[@]} == 1 && ${words[0]} =~ ^[0-9a-f]{32}$ ]] || { cli_bad 'backup preview takes the ID of an uploaded backup: 32 hexadecimal digits.'; return 2; }
            CLI_FINGERPRINT=$(fingerprint_hex "$CLI_FINGERPRINT") || { cli_bad 'backup preview needs --ca-fingerprint, the SHA-256 fingerprint of the CA the backup must hold.'; return 2; }
            CLI_REF=${words[0]} ;;
        'crl fix')
            cli_allow || return 2
            (( ${#words[@]} == 0 )) || { cli_bad 'crl fix takes no argument.'; return 2; } ;;
        'update list')
            cli_allow || return 2
            (( ${#words[@]} == 0 )) || { cli_bad 'update list takes no argument.'; return 2; } ;;
        'programs access')
            cli_allow || return 2
            (( ${#words[@]} <= 1 )) || { cli_bad 'programs access takes off, local or remote, or nothing to say what it is now.'; return 2; }
            case ${words[0]:-} in ''|off|local|remote) ;; *) cli_bad 'programs access takes off, local or remote.'; return 2 ;; esac
            CLI_REF=${words[0]:-} ;;
        'programs list')
            cli_allow || return 2
            (( ${#words[@]} == 0 )) || { cli_bad 'programs list takes no argument.'; return 2; } ;;
        'programs show'|'programs disable'|'programs enable')
            cli_allow || return 2
            (( ${#words[@]} == 1 )) || { cli_bad "$CLI_COMMAND takes the program: its ID or its name."; return 2; }
            CLI_REF=${words[0]} ;;
        'programs add')
            cli_allow kind scopes reach max-users || return 2
            (( ${#words[@]} == 1 )) || { cli_bad 'programs add takes the name of the program.'; return 2; }
            CLI_NAME=${words[0]} ;;
        'programs set-access')
            cli_allow scopes reach max-users || return 2
            (( ${#words[@]} == 1 )) || { cli_bad 'programs set-access takes the program: its ID or its name.'; return 2; }
            [[ -n $CLI_GIVEN ]] || { cli_bad 'programs set-access needs what changes: --scopes, --reach or --max-users.'; return 2; }
            CLI_REF=${words[0]} ;;
        'programs new-key')
            cli_allow || return 2
            (( ${#words[@]} == 1 )) || { cli_bad 'programs new-key takes the program: its ID or its name.'; return 2; }
            CLI_REF=${words[0]}
            if (( ! CLI_YES )); then cli_bad 'programs new-key makes the old key useless at once: the program cannot connect until it has the new one, and everyone signed in through a console is signed out. Nothing was changed. Say --yes to do it.'; return 2; fi ;;
        'programs remove')
            cli_allow || return 2
            (( ${#words[@]} == 1 )) || { cli_bad 'programs remove takes the program: its ID or its name.'; return 2; }
            CLI_REF=${words[0]}
            if (( ! CLI_YES )); then cli_bad "programs remove takes the program away for good: its key and its SSH keys stop working at once, everyone signed in through a console is signed out, and its users stay, as the server's own. Nothing was changed. Say --yes to do it."; return 2; fi ;;
        'programs ssh-add')
            cli_allow || return 2
            (( ${#words[@]} == 1 )) || { cli_bad 'programs ssh-add takes the program, and the line of its .pub file on standard input.'; return 2; }
            CLI_REF=${words[0]} ;;
        'programs ssh-list')
            cli_allow || return 2
            (( ${#words[@]} <= 1 )) || { cli_bad 'programs ssh-list takes a program, or nothing for all of them.'; return 2; }
            CLI_REF=${words[0]:-} ;;
        'programs ssh-remove')
            cli_allow || return 2
            (( ${#words[@]} == 2 )) || { cli_bad 'programs ssh-remove takes the program and the fingerprint of the key, SHA256:...'; return 2; }
            CLI_REF=${words[0]} CLI_FINGERPRINT=${words[1]} ;;
        expiring)
            cli_allow days || return 2
            (( ${#words[@]} == 0 )) || { cli_bad 'expiring takes no argument.'; return 2; }
            if [[ -n $CLI_DAYS ]] && (( 10#$CLI_DAYS > 36500 )); then cli_bad '--days is at most 36500.'; return 2; fi ;;
        *) cli_bad "No such command: $CLI_COMMAND"; return 2 ;;
    esac
    if [[ $group == profile && $CLI_COMMAND != 'profile add' && -z $CLI_REF ]]; then cli_bad 'Give the profile.'; return 2; fi
    return 0
}

# ---------- finding the user or the profile ----------
cli_find_user() {
    # cli_find_user <ID or name>: sets CLI_USER_ID. An ID is checked to be there. A name is looked for as the users' menu
    # searches, then must be exactly one user's, in any letter case: no name that two users have is ever taken for one of
    # them. Says why not, and returns ACT_NOT_FOUND, ACT_CONFLICT for a name that is not one user's, or 1.
    local ref=$1 out kind id state count name page=1 pages=1
    local -a found=()
    CLI_USER_ID=''
    if [[ $ref =~ ^[0-9a-f]{32}$ ]]; then
        if ! out=$(users_core get --id "$ref" 2>&1); then
            users_say_refusal "$out"
            case $out in 'REFUSED: not_found'*) return "$ACT_NOT_FOUND" ;; esac
            return 1
        fi
        CLI_USER_ID=$ref
        return 0
    fi
    while :; do
        if ! out=$(users_core list --search "$ref" --per-page 500 --page "$page" 2>&1); then users_say_refusal "$out"; return 1; fi
        while IFS=$'\t' read -r kind id state count name; do
            case $kind in
                user) if [[ ${name,,} == "${ref,,}" ]]; then found+=("$id"); fi ;;
                page) pages=$state ;;
            esac
        done <<<"$out"
        if (( page >= pages )); then break; fi
        page=$((page + 1))
    done
    case ${#found[@]} in
        0) warn "No user is called \"$(safe_text "$ref")\". Give the ID of the user, as menu 2 shows it."; return "$ACT_NOT_FOUND" ;;
        1) CLI_USER_ID=${found[0]} ;;
        *) warn "More than one user is called \"$(safe_text "$ref")\": ${found[*]}. Nothing was changed. Give the ID of one."; return "$ACT_CONFLICT" ;;
    esac
}
cli_find_profile() {
    # cli_find_profile <ID or name> [<user ID or name> [need]]: sets CLI_PROFILE_ID and, when it is known, CLI_PROFILE_USER and
    # CLI_PROFILE_STATE (active, revoked). With a user, the profile is one of its profiles, by ID or by name in any letter
    # case, as the users' menu picks it; a name two profiles have is no profile. Without, it is an ID, and its user is looked
    # for among those that match it. With need, a profile no user holds is an error. Returns ACT_NOT_FOUND, ACT_CONFLICT, 1.
    local ref=$1 userref=${2:-} need=${3:-} out kind id state ca name uid
    local -a found=() states=() holders=()
    CLI_PROFILE_ID='' CLI_PROFILE_USER='' CLI_PROFILE_STATE=''
    if [[ -n $userref ]]; then
        cli_find_user "$userref" || return
        holders=("$CLI_USER_ID")
    else
        if ! valid_existing_name "$ref"; then warn 'Give the ID of the profile, or its name with --user.'; return "$ACT_INVALID"; fi
        if ! out=$(users_core list --search "$ref" --per-page 50 2>&1); then users_say_refusal "$out"; return 1; fi
        while IFS=$'\t' read -r kind id _; do if [[ $kind == user ]]; then holders+=("$id"); fi; done <<<"$out"
    fi
    for uid in "${holders[@]}"; do
        out=$(users_core get --id "$uid" 2>&1) || continue
        while IFS=$'\t' read -r kind id state ca name; do
            [[ $kind == profile ]] || continue
            if [[ $id == "$ref" || -n $userref && ${name,,} == "${ref,,}" ]]; then found+=("$id") states+=("$state") CLI_PROFILE_USER=$uid; fi
        done <<<"$out"
    done
    case ${#found[@]} in
        0)
            if [[ -z $userref && -z $need ]]; then CLI_PROFILE_ID=$ref; return 0; fi
            warn "No profile \"$(safe_text "$ref")\" is listed${userref:+ for that user}. Menu 2 shows them."
            return "$ACT_NOT_FOUND" ;;
        1) CLI_PROFILE_ID=${found[0]} CLI_PROFILE_STATE=${states[0]} ;;
        *) warn "More than one profile is called \"$(safe_text "$ref")\": ${found[*]}. Nothing was changed. Give the ID of one."; CLI_PROFILE_USER=''; return "$ACT_CONFLICT" ;;
    esac
}

# ---------- what each command does ----------
cli_do_user_create() {
    local rc=0
    users_ready || { fail 'The users are not ready yet. Run sudo darban once, or look at sudo darban status.'; return 1; }
    CREATE_USER_OPTIONS=()
    if [[ -n $CLI_PLAN ]]; then CREATE_USER_OPTIONS+=(--plan "$CLI_PLAN"); fi
    if [[ -n $CLI_VOLUME ]]; then CREATE_USER_OPTIONS+=(--bytes "$CLI_VOLUME"); fi
    if [[ -n $CLI_DAYS ]]; then CREATE_USER_OPTIONS+=(--days "$CLI_DAYS"); fi
    if [[ -n $CLI_RESET ]]; then CREATE_USER_OPTIONS+=(--reset "$CLI_RESET"); fi
    if [[ -n $CLI_START ]]; then CREATE_USER_OPTIONS+=(--start "$CLI_START"); fi
    if [[ -n $CLI_PROFILE_NAME ]]; then CREATE_USER_OPTIONS+=(--profile-name "$CLI_PROFILE_NAME"); fi
    if [[ -n $CLI_CALLER ]]; then CREATE_USER_OPTIONS+=(--caller "$CLI_CALLER"); fi
    if [[ -n $CLI_REFERENCE ]]; then CREATE_USER_OPTIONS+=(--reference "$CLI_REFERENCE"); fi
    if [[ -n $CLI_DIGEST ]]; then CREATE_USER_OPTIONS+=(--digest "$CLI_DIGEST"); fi
    CREATE_USER_STRICT=1
    act_client_create "$CLI_NAME" auto || rc=$?
    if [[ -n $CREATED_ID ]]; then
        info "The profile is kept on the server: $OUT_DIR/$CREATED_ID.ovpn. To hand it out: sudo darban profile share $CREATED_ID"
    fi
    return "$rc"
}
cli_do_user_rename() {
    users_ready || true
    cli_find_user "$CLI_REF" || return
    act_users_change rename --id "$CLI_USER_ID" --name "$CLI_NAME" || return
    ok "The user is now called \"$(safe_text "$CLI_NAME")\"."
}
cli_do_user_suspend() {
    users_ready || true
    cli_find_user "$CLI_REF" || return
    act_user_suspend "$CLI_USER_ID" suspend
}
cli_do_user_resume() {
    users_ready || true
    cli_find_user "$CLI_REF" || return
    act_user_suspend "$CLI_USER_ID" resume
}
cli_do_user_delete() {
    users_ready || true
    cli_find_user "$CLI_REF" || return
    act_user_delete "$CLI_USER_ID" ${CLI_CALLER:+--caller "$CLI_CALLER"} ${CLI_IF_VERSION:+--if-version "$CLI_IF_VERSION"}
}
cli_do_batch_suspend() { users_ready || true; act_batch suspend '' "${CLI_IDS[@]}"; }
cli_do_batch_resume() { users_ready || true; act_batch resume '' "${CLI_IDS[@]}"; }
cli_do_batch_add_days() { users_ready || true; act_batch add-days "$CLI_NUMBER" "${CLI_IDS[@]}"; }
cli_do_batch_add_volume() { users_ready || true; act_batch add-volume "$CLI_NUMBER" "${CLI_IDS[@]}"; }
cli_do_user_add_days() {
    users_ready || true
    cli_find_user "$CLI_REF" || return
    act_user_days add-days "$CLI_USER_ID" --days "$CLI_NUMBER" \
        ${CLI_CALLER:+--caller "$CLI_CALLER"} ${CLI_REFERENCE:+--reference "$CLI_REFERENCE"}
}
cli_do_user_set_days() {
    users_ready || true
    cli_find_user "$CLI_REF" || return
    act_user_days set-duration "$CLI_USER_ID" --days "$CLI_NUMBER" \
        ${CLI_CALLER:+--caller "$CLI_CALLER"} ${CLI_IF_VERSION:+--if-version "$CLI_IF_VERSION"}
}
cli_do_user_set_start() {
    users_ready || true
    cli_find_user "$CLI_REF" || return
    act_user_days set-start "$CLI_USER_ID" --start "$CLI_START" \
        ${CLI_CALLER:+--caller "$CLI_CALLER"} ${CLI_IF_VERSION:+--if-version "$CLI_IF_VERSION"}
}
cli_do_user_add_volume() {
    users_ready || true
    cli_find_user "$CLI_REF" || return
    act_user_volume add-volume "$CLI_USER_ID" --bytes "$CLI_NUMBER" \
        ${CLI_CALLER:+--caller "$CLI_CALLER"} ${CLI_REFERENCE:+--reference "$CLI_REFERENCE"}
}
cli_do_user_set_volume() {
    users_ready || true
    cli_find_user "$CLI_REF" || return
    act_user_volume set-volume "$CLI_USER_ID" --bytes "$CLI_NUMBER" \
        ${CLI_CALLER:+--caller "$CLI_CALLER"} ${CLI_IF_VERSION:+--if-version "$CLI_IF_VERSION"}
}
cli_do_user_set_reset() {
    users_ready || true
    cli_find_user "$CLI_REF" || return
    act_user_volume set-reset "$CLI_USER_ID" --reset "$CLI_RESET" \
        ${CLI_CALLER:+--caller "$CLI_CALLER"} ${CLI_IF_VERSION:+--if-version "$CLI_IF_VERSION"}
}
cli_do_user_addon() {
    users_ready || true
    cli_find_user "$CLI_REF" || return
    ADDON_CALLER=$CLI_CALLER ADDON_REFERENCE=$CLI_REFERENCE
    act_user_addon "$CLI_USER_ID" "$CLI_ADDON"
}
cli_do_user_renew() {
    local -a options=()
    users_ready || true
    cli_find_user "$CLI_REF" || return
    if [[ -n $CLI_PLAN ]]; then options+=(--plan "$CLI_PLAN"); fi
    if [[ -n $CLI_VOLUME ]]; then options+=(--bytes "$CLI_VOLUME"); fi
    if [[ -n $CLI_DAYS ]]; then options+=(--days "$((10#$CLI_DAYS))"); fi
    if [[ -n $CLI_RESET ]]; then options+=(--reset "$CLI_RESET"); fi
    if [[ -n $CLI_START ]]; then options+=(--start "$CLI_START"); fi
    if [[ -n $CLI_REMAINING ]]; then options+=(--remaining "$CLI_REMAINING"); fi
    if [[ -n $CLI_REFERENCE ]]; then options+=(--reference "$CLI_REFERENCE"); fi
    if [[ -n $CLI_IF_VERSION ]]; then options+=(--if-version "$CLI_IF_VERSION"); fi
    if [[ -n $CLI_CALLER ]]; then options+=(--caller "$CLI_CALLER"); fi
    act_user_renew "$CLI_USER_ID" "${options[@]}"
}
cli_do_profile_add() {
    local rc=0
    users_ready || true
    cli_find_user "$CLI_REF" || return
    CREATE_USER_STRICT=1
    PROFILE_CALLER=$CLI_CALLER
    act_profile_add "$CLI_USER_ID" "$CLI_NAME" || rc=$?
    if [[ -n $CREATED_ID ]]; then
        info "The profile is kept on the server: $OUT_DIR/$CREATED_ID.ovpn. To hand it out: sudo darban profile share $CREATED_ID"
    fi
    return "$rc"
}
cli_do_profile_rename() {
    users_ready || true
    cli_find_profile "$CLI_REF" "$CLI_USER_REF" || return
    act_users_change profile-rename ${CLI_PROFILE_USER:+--id "$CLI_PROFILE_USER"} --profile "$CLI_PROFILE_ID" --name "$CLI_NAME" || return
    ok "The profile is now called \"$(safe_text "$CLI_NAME")\"."
}
cli_do_profile_revoke() {
    users_ready || true
    cli_find_profile "$CLI_REF" "$CLI_USER_REF" || return
    act_client_revoke "$CLI_PROFILE_ID"
}
cli_do_profile_remove() {
    # A profile that is active is revoked first, as menu 2 does; then it is hidden from every list. When the first is done
    # and the second is not, the result is partial, and the same command finishes it.
    # One the CA has revoked already is only removed, and one the CA does not have cannot be revoked.
    local rc=0 ca
    users_ready || true
    cli_find_profile "$CLI_REF" "$CLI_USER_REF" need || return
    if [[ $CLI_PROFILE_STATE == active ]]; then
        ca=$(profile_ca_state "$CLI_PROFILE_USER" "$CLI_PROFILE_ID") || ca=active
        case $ca in
            revoked) CLI_PROFILE_STATE=revoked ;;
            foreign|unsure)
                act_profile_unlisted_remove "$CLI_PROFILE_USER" "$CLI_PROFILE_ID" || return
                ok 'The profile is removed from the lists.'
                return 0 ;;
        esac
    fi
    if [[ $CLI_PROFILE_STATE == active ]]; then
        act_client_revoke "$CLI_PROFILE_ID" || return
    fi
    act_users_change profile-remove --id "$CLI_PROFILE_USER" --profile "$CLI_PROFILE_ID" || rc=$?
    if (( rc != 0 )); then
        if [[ $CLI_PROFILE_STATE == active ]]; then
            record partial profile "$CLI_PROFILE_ID" 'it is revoked, but it is still listed: run the same command again'
            return "$ACT_PARTIAL"
        fi
        return "$rc"
    fi
    ok 'The profile is removed from the lists.'
}
cli_do_profile_share() {
    # The profile as a file kept on the server, with the copy for the SSH user and the commands that fetch it: what menu 5
    # does for "keep it on the server". A temporary link needs a port and a certificate for it, and stays in the menu.
    local file kind
    users_ready || true
    cli_find_profile "$CLI_REF" "$CLI_USER_REF" || return
    act_profile_write "$CLI_PROFILE_ID" 'profile shared on the command line' "$CLI_PROTOCOL" copy || return
    file=$OUT_DIR/$CLI_PROFILE_ID.ovpn
    if [[ -n $DOWNLOAD_FILE ]]; then file=$DOWNLOAD_FILE; fi
    info "Kept on the server: $file. $(kept_until "$CLI_PROFILE_ID")"
    if [[ -n $DOWNLOAD_SSH_HOST ]]; then
        for kind in windows unix sftp; do say "  $(download_command "$kind" "$file")"; done
    fi
}
cli_do_profile_download() {
    # The whole profile, for the machine interface: nothing is kept, and it is no share.
    users_ready || true
    cli_find_profile "$CLI_REF" "$CLI_USER_REF" need || return
    act_profile_file "$CLI_PROFILE_ID" "$CLI_PROTOCOL"
}
cli_do_profile_link() {
    # A temporary link for the profile, as menu 5 makes it, without a question: the address, the link port and a
    # certificate that covers the link must be there already (the first link from the menu sets them up). Record:
    # share <link ID> <expires> <address>; the address opens the link, so it is shown here once and kept nowhere else
    # but in the link's own files.
    local host seconds
    users_ready || true
    cli_find_profile "$CLI_REF" "$CLI_USER_REF" need || return
    seconds=${CLI_LIFETIME:-$(( $(link_hours) * 3600 ))}
    host=$(domain)
    if [[ -z $host ]] || ! valid_endpoint "$host" || { ! port_share_on && [[ -z $LINK_PORT ]]; }; then
        warn 'Links are not set up on this server yet. Make the first one from the menu: sudo darban, then 5.'
        return "$ACT_UNAVAILABLE"
    fi
    if ! link_cert_usable "$host" "$seconds"; then
        warn 'The link certificate does not cover a link that long. Make a link from the menu, which renews it: sudo darban, then 5.'
        return "$ACT_UNAVAILABLE"
    fi
    PROFILE_PASSWORD=''
    act_profile_write "$CLI_PROFILE_ID" 'profile rebuilt for a link on the command line' "$CLI_PROTOCOL" || return
    act_link_make "$CLI_PROFILE_ID" "$seconds" "$CLI_PROTOCOL" || return
    record share "$LINK_ID" "$LINK_EXPIRES" "$LINK_URL"
}
cli_do_profile_end_link() {
    # The open link LINK ends now, as menu 6 cancels it. ACT_NOT_FOUND: it had ended already, or never was.
    if [[ ! $CLI_REF =~ ^[0-9a-f]{64}$ ]]; then warn 'A link ID is 64 hexadecimal digits.'; return "$ACT_INVALID"; fi
    if ! link_meta "$LINK_DIR/$CLI_REF.meta"; then warn 'No open link has this ID: it may have ended already.'; return "$ACT_NOT_FOUND"; fi
    act_link_cancel "$LINK_DIR/$CLI_REF.meta" "$LM_NAME"
}
cli_do_backup_set_key() {
    local who=root
    if [[ $CLI_CALLER == person:* ]]; then
        who=$CLI_CALLER
        # The audit names the person too: this process is root's, with no sudo user (audit, lib/ui.sh).
        DARBAN_JOB_ACTOR=$who
    fi
    act_backup_set_key "$CLI_REF" "$who"
}
cli_do_backup_preview() { act_restore_preview "$CLI_REF" "$CLI_FINGERPRINT"; }
cli_do_update_list() { act_update_versions; }
cli_do_programs_access() {
    cli_programs_root || return
    if [[ -z $CLI_REF ]]; then act_programs_access_show; else act_programs_access "$CLI_REF"; fi
}
cli_programs_root() {
    # Root's on the server only: no request of the machine interface reaches the programs or opens a way in.
    if [[ ${DARBAN_CALLER:-} == api ]]; then warn 'The programs are root'"'"'s only, on the server.'; return "$ACT_INVALID"; fi
    darban_require_root || return 1
}
cli_programs_find() { cli_programs_root || return; programs_find "$CLI_REF"; }
cli_do_programs_list() {
    cli_programs_root || return
    act_programs_list
}
cli_do_programs_show() { cli_programs_find || return; act_program_show "$PROGRAM_ID"; }
cli_do_programs_add() {
    # The safe defaults: a service, with the reach own, the scopes read and manage, and no cap. A console has no reach.
    local kind=${CLI_KIND:-service} reach=$CLI_REACH
    cli_programs_root || return
    if [[ $kind == service && -z $reach ]]; then reach=own; fi
    act_program_add "$CLI_NAME" "$kind" "${CLI_SCOPES:-read,manage}" "$reach" "$CLI_MAX_USERS"
}
cli_do_programs_set_access() {
    # What is not given stays as it is: darban-core sets all of it anew.
    local scopes reach most
    cli_programs_find || return
    IFS=$'\t' read -r _ _ _ scopes reach most _ <<<"$PROGRAM_FIELDS"
    if [[ $reach == - ]]; then reach=''; fi
    if [[ $most == - ]]; then most=''; fi
    if [[ "$CLI_GIVEN " == *' scopes '* ]]; then scopes=$CLI_SCOPES; fi
    if [[ "$CLI_GIVEN " == *' reach '* ]]; then reach=$CLI_REACH; fi
    if [[ "$CLI_GIVEN " == *' max-users '* ]]; then most=$CLI_MAX_USERS; fi
    act_program_set_access "$PROGRAM_ID" "$scopes" "$reach" "$most"
}
cli_do_programs_new_key() { cli_programs_find || return; act_program_new_key "$PROGRAM_ID"; }
cli_do_programs_disable() { cli_programs_find || return; act_program_state "$PROGRAM_ID" disable; }
cli_do_programs_enable() { cli_programs_find || return; act_program_state "$PROGRAM_ID" enable; }
cli_do_programs_remove() {
    cli_programs_find || return
    # Said before: once it is gone, its kind and its users are not known any more.
    PROGRAM_ACTIVE=$(programs_active "$PROGRAM_ID" "$PROGRAM_KIND")
    act_program_remove "$PROGRAM_ID"
}
cli_do_programs_ssh_add() {
    # The line of a .pub file, on standard input: a pipe or a file, never the terminal, since nothing here asks.
    local text
    cli_programs_find || return
    if [[ -t 0 ]]; then warn 'Give the line of the .pub file on standard input: sudo darban programs ssh-add PROGRAM < key.pub'; return "$ACT_INVALID"; fi
    text=$(head -c 16384) || text=''
    act_program_ssh_add "$PROGRAM_ID" "$text"
}
cli_do_programs_ssh_list() {
    if [[ -z $CLI_REF ]]; then cli_programs_root || return; act_program_ssh_list; return; fi
    cli_programs_find || return
    act_program_ssh_list "$PROGRAM_ID"
}
cli_do_programs_ssh_remove() { cli_programs_find || return; act_program_ssh_remove "$PROGRAM_ID" "$CLI_FINGERPRINT"; }
cli_do_crl_fix() {
    # What darban repair-crl does, with no question: a session of a revoked client that only a restart of OpenVPN would
    # end is an open_session record, as in profile revoke. Records: those of act_repair_crl, open_session <name>, partial
    # links, and crl <certificates it lists> <when it must be renewed> of the CRL published now.
    local data='' rc=0 end line serials next count=0
    local -a lines=()
    capture_records data act_repair_crl || rc=$?
    ca_unlock
    # Nothing was repaired: the reason is said above.
    if (( rc != 0 && rc != ACT_PARTIAL )); then return "$ACT_UNAVAILABLE"; fi
    if [[ -n $data ]]; then mapfile -t lines <<<"$data"; fi
    for line in "${lines[@]}"; do
        if [[ $line != target$'\t'* ]]; then printf '%s\n' "$line" >&3; continue; fi
        end=0
        act_session_end "${line#target$'\t'}" || end=$?
        if (( end == ACT_PARTIAL )); then record open_session "${line#target$'\t'}"; fi
    done
    if (( rc == ACT_PARTIAL )); then record partial links - 'the blocklist is whole, but some links or files of revoked clients could not be deleted: run it again'; fi
    if serials=$(darban_crl_serials "$DARBAN_CRL") && next=$(darban_crl_expiry_epoch "$DARBAN_CRL"); then
        if [[ -n $serials ]]; then count=$(wc -l <<<"$serials"); fi
        record crl "$((count))" "$next"
    fi
    return "$rc"
}

# ---------- running them ----------
cli_report() {
    # cli_report <the action's status> <its records>: the end of a command. A person reads what was done, and what was not
    # (a "partial" record); with --json the document is made by darban-core cli result, on the real standard output (fd 5),
    # whatever the action said went to standard error.
    local rc=$1 data=$2 status=ok exit=0 reason='' kind a b c d _ line
    case $rc in
        0) ;;
        "$ACT_PARTIAL") status=partial exit=3 reason=error ;;
        *)
            status=failed exit=1
            case $rc in
                "$ACT_INVALID") reason=invalid ;;
                "$ACT_CONFLICT") reason=conflict ;;
                "$ACT_NOT_FOUND") reason=not_found ;;
                "$ACT_UNAVAILABLE") reason=unavailable ;;
                "$ACT_LIMIT") reason=user_limit_reached ;;
                "$ACT_REFERENCE") reason=reference_used ;;
                *) reason=error ;;
            esac ;;
    esac
    if [[ $status == partial && $'\n'$data != *$'\npartial\t'* ]]; then
        data+=${data:+$'\n'}$'partial\tcommand\t-\tit stopped half way: see the messages above'
    fi
    if (( CLI_JSON )); then
        # The key of a program goes into the document through this pipe, from memory, and is in no record of a file.
        { if [[ -n $data ]]; then printf '%s\n' "$data"; fi
          if [[ -n ${PROGRAM_KEY:-} ]]; then printf 'program_key\t%s\t%s\n' "$PROGRAM_KEY_ID" "$PROGRAM_KEY"; fi; } \
            | "$DARBAN_CORE" cli result --command "$CLI_COMMAND" --status "$status" --exit "$exit" ${reason:+--reason "$reason"} >&5 \
            || darban_error 'The result could not be written as JSON.'
        return 0
    fi
    if [[ $CLI_COMMAND == 'programs list' && $'\n'$data != *$'\n'program$'\t'* && $status == ok ]]; then
        info 'No program yet. To make one: sudo darban programs add NAME'
    fi
    while IFS= read -r line; do
        IFS=$'\t' read -r kind a b c d _ <<<"$line"
        case $kind in
            user) if [[ $b == again ]]; then ok "User $a: this was done before with the same reference. Nothing was changed."; else ok "User $a: $b."; fi ;;
            client) ok "Certificate $a: $b." ;;
            member) ok "Profile $b of user $a: $c." ;;
            # When the days end is said already, as a date (user_time_say).
            limit) if [[ $b != ends ]]; then ok "User $a: $b is now $c."; fi ;;
            item) if [[ $c == - ]]; then ok "User $a: $b."; else warn "User $a: $b ($c)."; fi ;;
            revoked) ok "Revoked: $(safe_text "$(client_label "$a")")." ;;
            share) ok "Link $a, until $(date -u -d "@$b" '+%Y-%m-%d %H:%M UTC' 2>/dev/null || printf '%s' "$b"): $c" ;;
            backup_key) ok "Backups are locked with the key $a. Make one now: sudo darban, then 8 and 4." ;;
            crl) ok "The blocklist lists $a certificates, and must be renewed by $(date -u -d "@$b" '+%Y-%m-%d %H:%M UTC' 2>/dev/null || printf '%s' "$b")." ;;
            restore_preview) ok "This backup would restore: $d valid clients, of the CA $c, and ${line##*$'\t'} programs." ;;
            versions) ok "v$c is installed. Releases: $(update_summary)." ;;
            access) access_text "$a" ;;
            program) cli_program_text "${line#program$'\t'}" ;;
            ssh_key) say "  SSH key of $a: $d ($b $c), added $(date -u -d "@${line##*$'\t'}" '+%Y-%m-%d' 2>/dev/null || printf '%s' "${line##*$'\t'}")" ;;
            ssh_key_removed) ok "The SSH key $b of $a signs in no more." ;;
            program_removed)
                ok "The program $a is removed: its key and its SSH keys are refused from now on."
                if [[ ${PROGRAM_KIND:-} == service ]]; then
                    if [[ ${PROGRAM_ACTIVE:-} == - ]]; then PROGRAM_ACTIVE=''; fi
                    info "Its users${PROGRAM_ACTIVE:+ ($PROGRAM_ACTIVE active)} stay and go on connecting, as the server's own."
                else
                    info 'Everyone signed in through it is signed out.'
                fi ;;
            release) if [[ $c == yes ]]; then warn "v$a changes how the server keeps its data: after it, going back is not possible."; fi ;;
            previous) if [[ $b == yes ]]; then ok "v$a is kept for going back."; else info "v$a is kept, but cannot read the data this server keeps now: going back is not possible."; fi ;;
            clash) warn "The profile $a is held by one user here and by another in the backup: such a backup is not restored." ;;
            open_session) info "Its connection stays open until OpenVPN restarts: sudo systemctl restart $DARBAN_UNIT" ;;
            partial) warn "NOT FINISHED ($a $b): $c" ;;
        esac
    done <<<"$data"
    if [[ $status == partial ]]; then warn "Done in part (exit code 3): the lines above say what is left."; fi
}
cli_exec() {
    # cli_exec: runs the command parsed by cli_parse, in the subshell of run_action. Returns the status of its action, which
    # run_action keeps in ACTION_RAW_RC for cli_command.
    local data='' rc=0 action
    if (( CLI_JSON )); then exec 5>&1 1>&2; fi
    # The key of a program is printed once by its action in text, and goes only into the document with --json.
    PROGRAM_KEY='' PROGRAM_KEY_ID='' PROGRAM_KEY_SHOW=$(( ! CLI_JSON ))
    action=${CLI_COMMAND// /_}
    capture_records data "cli_do_${action//-/_}" || rc=$?
    cli_report "$rc" "$data"
    return "$rc"
}
cli_command() {
    # cli_command: darban user, profile, batch, backup, crl and update list, after cli_parse. Its exit status is the
    # one the top of this file describes.
    run_action cli_exec
    case $ACTION_RAW_RC in
        0) return 0 ;;
        "$ACT_PARTIAL") return 3 ;;
    esac
    if (( ACTION_RC == 0 )); then return 1; fi
    return "$ACTION_RC"
}
cli_expiring_run() { act_expiring "$((10#${CLI_DAYS:-$EXPIRY_WARN_DAYS}))" "$CLI_JSON" 3>&1; }
cli_list_json() { act_client_json 3>&1; }
cli_status_json() {
    # cli_status_json: darban status --json. The same checks as darban status, as records, made into one document by
    # darban-core cli status; the exit status is darban status's: 1 when a check is bad.
    local data rc=0
    capture_records data act_status_records || rc=$?
    { if [[ -n $data ]]; then printf '%s\n' "$data"; fi; } | "$DARBAN_CORE" cli status || return 1
    return "$rc"
}
