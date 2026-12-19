#!/usr/bin/env bash
# Sending the encrypted backups elsewhere: Telegram, email and rclone. The sending is bin/darban-backup-send, installed as
# $BACKUP_SEND; this file keeps its settings and its three stubs in the hooks folder, and has the screen of Maintenance 5.
# A part of bin/darban, which sources it after lib/darban/paths.sh and lib/darban/config.sh.

delivery_label() {
    case $1 in
        telegram) printf 'Telegram' ;;
        email) printf 'Email' ;;
        rclone) printf 'Cloud storage (rclone)' ;;
    esac
}
delivery_get() {
    # delivery_get <KEY>: its value in the settings, or nothing. The file is read as data, never as shell.
    [[ -f $BACKUP_SEND_CONF && ! -L $BACKUP_SEND_CONF ]] || return 1
    awk -v k="$1" 'index($0, k "=") == 1 {print substr($0, length(k) + 2); found = 1; exit} END {exit !found}' "$BACKUP_SEND_CONF"
}
delivery_on() { [[ $(delivery_get "${1^^}_ON" 2>/dev/null) == yes ]]; }
delivery_put() {
    # delivery_put <KEY=value>...: the settings with these keys set and every other key as it was. One file, mode 600, put
    # in place by one rename; a value holds no control character.
    local pair key temp keep
    for pair in "$@"; do
        [[ $pair =~ ^[A-Z_]+= && $pair != *[[:cntrl:]]* ]] || { darban_error 'A setting holds a character that cannot be saved.'; return 1; }
    done
    install -d -o root -g root -m 711 "$CONFIG_DIR" || return 1
    temp=$(mktemp "$CONFIG_DIR/.backup-send.XXXXXXXX") || return 1
    darban_tmp_register "$temp"
    keep=$(printf '%s\n' "${@%%=*}")
    {
        if [[ -f $BACKUP_SEND_CONF && ! -L $BACKUP_SEND_CONF ]]; then
            while IFS= read -r line || [[ -n $line ]]; do
                key=${line%%=*}
                grep -qxF -- "$key" <<<"$keep" || printf '%s\n' "$line"
            done <"$BACKUP_SEND_CONF"
        fi
        printf '%s\n' "$@"
    } >"$temp" && chmod 600 "$temp" && mv -f -- "$temp" "$BACKUP_SEND_CONF"
}
delivery_drop() {
    # delivery_drop <sender>: every setting of the sender, secrets included, is deleted.
    local prefix=${1^^}_ temp line
    [[ -f $BACKUP_SEND_CONF ]] || return 0
    temp=$(mktemp "$CONFIG_DIR/.backup-send.XXXXXXXX") || return 1
    darban_tmp_register "$temp"
    while IFS= read -r line || [[ -n $line ]]; do
        [[ $line == "$prefix"* ]] || printf '%s\n' "$line"
    done <"$BACKUP_SEND_CONF" >"$temp" && chmod 600 "$temp" && mv -f -- "$temp" "$BACKUP_SEND_CONF"
}
delivery_stub_text() {
    printf '#!/bin/sh\n%s%s. Settings: Maintenance > Send backups elsewhere.\nexec %s %s "$@"\n' "$DELIVERY_MARK" "$1" "$BACKUP_SEND" "$1"
}
delivery_stub_ours() {
    # delivery_stub_ours <file>: true for a stub this tool made: a plain file whose second line begins with the mark.
    local line
    [[ -f $1 && ! -L $1 ]] || return 1
    line=$(sed -n 2p -- "$1" 2>/dev/null)
    [[ $line == "$DELIVERY_MARK"* ]]
}
delivery_stub_put() {
    # delivery_stub_put <sender>: the stub of the sender in the hooks folder: root's, mode 700, and it only starts the
    # installed script. A hook the owner wrote under that name, a link, or a folder that is not root's with mode 700 is
    # never touched; it is said, and 1 is returned.
    local stub=$BACKUP_HOOKS/darban-send-$1 temp
    if [[ ! -e $BACKUP_HOOKS && ! -L $BACKUP_HOOKS ]]; then install -d -o root -g root "$BACKUP_HOOKS" && chmod 700 "$BACKUP_HOOKS" || return 1; fi
    if [[ -L $BACKUP_HOOKS || ! -d $BACKUP_HOOKS || ! -O $BACKUP_HOOKS || $(stat -c %a "$BACKUP_HOOKS" 2>/dev/null) != 700 ]]; then
        fail "$BACKUP_HOOKS is not a folder of root's with mode 700, so no hook in it runs. Fix that first, or remove it."; return 1
    fi
    if [[ -L $stub || -e $stub ]] && ! delivery_stub_ours "$stub"; then
        fail "$stub is not ours, so it was left as it is. Move it away, or choose another name for your own hook."; return 1
    fi
    temp=$(mktemp "$BACKUP_HOOKS/.darban-send.XXXXXXXX") || return 1
    darban_tmp_register "$temp"
    delivery_stub_text "$1" >"$temp" && chmod 700 "$temp" && mv -f -- "$temp" "$stub"
}
delivery_stub_drop() {
    # Only a stub of ours goes; a hook of the owner's under the same name stays.
    if delivery_stub_ours "$BACKUP_HOOKS/darban-send-$1"; then rm -f -- "$BACKUP_HOOKS/darban-send-$1"; fi
}
delivery_run() {
    # delivery_run <seconds> <args of the sender>: the sender as a hook runs it: no environment, no input.
    local seconds=$1
    shift
    [[ -x $BACKUP_SEND ]] || { fail "$BACKUP_SEND is missing. Install the tool again: sudo darban update"; return 1; }
    timeout -k 5 "$seconds" env -i PATH="$BACKUP_HOOK_PATH" "$BACKUP_SEND" "$@" </dev/null 2>&1
}
delivery_try() {
    # delivery_try <sender> <KEY=value>...: a test send with settings that are not saved: they go to the sender on its
    # standard input, and no file is written.
    local sender=$1
    shift
    [[ -x $BACKUP_SEND ]] || { printf '%s is missing. Install the tool again: sudo darban update\n' "$BACKUP_SEND"; return 1; }
    printf '%s\n' "$@" | timeout -k 5 130 env -i PATH="$BACKUP_HOOK_PATH" "$BACKUP_SEND" --try "$sender" 2>&1
}
act_delivery_save() {
    # act_delivery_save <sender> <KEY=value>...: the new settings are tried with a real test send, before anything is
    # written. Only when it works are they saved, with the stub, and the sender turned on. When it does not, nothing was
    # changed: a sender that was on stays on, with the settings and the stub it had. Record: delivery <sender>.
    # 1: nothing was changed.
    local sender=$1 out pair
    shift
    for pair in "$@"; do
        [[ $pair =~ ^[A-Z_]+= && $pair != *[[:cntrl:]]* ]] || { fail 'A value holds a character that cannot be saved.'; return 1; }
    done
    info 'Sending a small test file, to see that it arrives...'
    if ! out=$(delivery_try "$sender" "$@"); then
        fail "$(safe_text "${out:-The test did not finish.}")"
        info 'Nothing was changed.'
        return 1
    fi
    delivery_stub_put "$sender" || return 1
    delivery_put "$@" "${sender^^}_ON=yes" || { fail 'The settings could not be saved.'; return 1; }
    audit "backup delivery on: $sender"
    record delivery "$sender"
    ok "$(delivery_label "$sender") is on. The test file arrived; look for it, and delete it."
    info 'Each new backup is sent there after it is made. Only the encrypted file leaves this server.'
}
act_delivery_test() {
    # act_delivery_test <sender>: a test send, with the settings as they are.
    local out
    if out=$(delivery_run 130 --test "$1"); then ok "$(delivery_label "$1"): $(safe_text "$out")"; else fail "$(safe_text "${out:-The test did not finish.}")"; return 1; fi
}
act_delivery_off() {
    # act_delivery_off <sender>: the sender is off: its stub goes, and its settings with the secret are deleted.
    delivery_stub_drop "$1"
    delivery_drop "$1" || { fail 'The settings could not be deleted.'; return 1; }
    audit "backup delivery off: $1"
    record delivery_off "$1"
    ok "$(delivery_label "$1") is off, and its settings, the secret too, are deleted from this server."
}
act_delivery_send_now() {
    # act_delivery_send_now: the newest backup, to every sender that is on. Record: delivery_sent. 1: none was sent.
    local archive sender sent=0 failed=0 out
    archive=$(readlink "$PKI_BACKUP_DIR/latest.tar.age" 2>/dev/null) || { fail 'There is no backup to send yet. Make one first: Maintenance 4.'; return 1; }
    archive=$PKI_BACKUP_DIR/${archive##*/}
    for sender in "${DELIVERY_SENDERS[@]}"; do
        delivery_on "$sender" || continue
        if out=$(delivery_run 130 "$sender" "$archive") && [[ $out == *'Sent to '* ]]; then ok "Sent to $(delivery_label "$sender")."; sent=$((sent + 1)); else fail "$(delivery_label "$sender"): $(safe_text "${out:-not sent}")"; failed=$((failed + 1)); fi
    done
    if (( sent + failed == 0 )); then info 'No sender is on. Turn one on: Maintenance 5.'; return 1; fi
    record delivery_sent "$sent"
    (( failed == 0 ))
}
delivery_command() {
    # darban backup-send: the newest backup, now, to the senders that are on.
    act_delivery_send_now
}
delivery_ask_secret() {
    # delivery_ask_secret <prompt>: REPLY is what was typed, which the terminal does not show. 1: cancelled.
    local value=''
    REPLY=''
    printf '%s' "$1" || true
    if ! read -rs -t "$IDLE_TIMEOUT" value; then printf '\n' || true; cancelled; return 1; fi
    printf '\n' || true
    if [[ -z $value ]]; then cancelled; return 1; fi
    REPLY=$value
}
delivery_ask() {
    # delivery_ask <prompt> <validator> <hint> [default]: re-asks until valid. Enter takes the default, and cancels when
    # there is none. 1: cancelled.
    local prompt=$1 validator=$2 hint=$3 default=${4:-}
    while :; do
        if ! ask "$prompt"; then cancelled; return 1; fi
        if [[ -z $REPLY ]]; then
            if [[ -z $default ]]; then cancelled; return 1; fi
            REPLY=$default
        fi
        if "$validator" "$REPLY"; then return 0; fi
        warn "$hint"
    done
}
# What goes into the settings file or an email header holds no control character and no new line: each validator below
# refuses one.
delivery_valid_telegram_token() { [[ $1 =~ ^[0-9]{5,15}:[A-Za-z0-9_-]{20,80}$ ]]; }
delivery_valid_chat() { [[ $1 =~ ^(-?[0-9]{1,20}|@[A-Za-z0-9_]{4,64})$ ]]; }
delivery_valid_host() { [[ $1 =~ ^[A-Za-z0-9.-]{1,253}$ ]]; }
delivery_valid_port() { [[ $1 =~ ^[0-9]{1,5}$ ]] && (( 10#$1 >= 1 && 10#$1 <= 65535 )); }
# A colon is refused: curl takes everything before the first one as the name, and the rest as the password.
delivery_valid_user() { [[ $1 =~ ^[^[:cntrl:]:]{1,200}$ ]]; }
delivery_valid_secret() { [[ $1 =~ ^[^[:cntrl:]]{1,200}$ ]]; }
delivery_valid_address() { [[ $1 =~ ^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,200}\.[A-Za-z]{2,}$ ]]; }
delivery_valid_remote() { [[ $1 =~ ^[A-Za-z0-9_.-]{1,64}:[A-Za-z0-9_./-]{0,200}$ ]]; }
delivery_valid_folder() { [[ $1 =~ ^[A-Za-z0-9_./-]{1,200}$ && $1 != *..* ]]; }
delivery_valid_path() { [[ $1 =~ ^/[A-Za-z0-9_./-]{1,200}$ ]]; }
delivery_state() {
    # delivery_state <sender>: off, on, or on with the word that its last send failed.
    if ! delivery_on "$1"; then printf 'off'; return; fi
    if grep -qw -- "darban-send-$1" "$PKI_BACKUP_DIR/.hooks-failed" 2>/dev/null; then printf 'on, last send failed'; else printf 'on'; fi
}
delivery_summary() {
    # The senders that are on, by name, or off: what Maintenance shows beside the item.
    local sender names=''
    for sender in "${DELIVERY_SENDERS[@]}"; do
        if delivery_on "$sender"; then names+="${names:+, }$(delivery_label "$sender")"; fi
    done
    printf '%s' "${names:-off}"
}
delivery_chats() {
    # delivery_chats <bot token>: "id<TAB>name" for each chat the bot can write to; or one line that says why not.
    printf '%s\n' "$1" | timeout -k 5 60 env -i PATH="$BACKUP_HOOK_PATH" "$BACKUP_SEND" --chats 2>&1
}
delivery_chat_pick() {
    # delivery_chat_pick <token>: sets CHAT to the chat the backups go to, found from the bot's own messages, or typed.
    # 1: cancelled.
    local chats id name n
    local -a ids=() opts=()
    CHAT=''
    while :; do
        say '  Now send any message to your bot, in Telegram. For a channel: make the bot an admin of it, and post a message there.'
        ask 'Press Enter when you have sent it (0 = type the chat id myself): ' || { cancelled; return 1; }
        if [[ $REPLY == 0 ]]; then
            delivery_ask 'Chat id, a number or @channel (Enter = cancel): ' delivery_valid_chat 'A number such as 123456789 or -1001234567890, or the @name of a channel.' || return 1
            CHAT=$REPLY; return 0
        fi
        chats=$(delivery_chats "$1") || { warn "$(safe_text "$chats")"; chats=''; }
        ids=() opts=()
        while IFS=$'\t' read -r id name; do
            [[ $id =~ ^-?[0-9]{1,20}$ ]] || continue
            ids+=("$id"); opts+=("$(safe_text "${name:-unnamed}") ($id)")
        done <<<"$chats"
        n=${#ids[@]}
        if (( n )); then
            opts+=('None of these: I will type the chat id' 'Look again')
            choose_one 'Which chat gets the backups?' "${opts[@]}" || { cancelled; return 1; }
            if (( CHOSEN <= n )); then CHAT=${ids[CHOSEN - 1]}; return 0; fi
            if (( CHOSEN == n + 1 )); then
                delivery_ask 'Chat id, a number or @channel (Enter = cancel): ' delivery_valid_chat 'A number such as 123456789 or -1001234567890, or the @name of a channel.' || return 1
                CHAT=$REPLY; return 0
            fi
        else
            choose_one 'No chat was found yet.' 'Look again, after sending the message' 'I will type the chat id' || { cancelled; return 1; }
            if (( CHOSEN == 2 )); then
                delivery_ask 'Chat id, a number or @channel (Enter = cancel): ' delivery_valid_chat 'A number such as 123456789 or -1001234567890, or the @name of a channel.' || return 1
                CHAT=$REPLY; return 0
            fi
        fi
    done
}
# The three screens below end 0 when the sender is on, 1 when its test did not work, 2 when the owner cancelled.
scr_delivery_telegram() {
    local token
    say '  1. In Telegram, talk to @BotFather, send /newbot, and follow what it says. It gives you a token like 123456789:ABC...'
    say '  2. Open your new bot and press Start.'
    delivery_ask_secret 'Bot token (not shown; Enter = cancel): ' || return 2
    token=$REPLY
    delivery_valid_telegram_token "$token" || { warn 'That is not a bot token: digits, a colon, then letters and digits.'; return 1; }
    delivery_chat_pick "$token" || return 2
    act_delivery_save telegram "TELEGRAM_TOKEN=$token" "TELEGRAM_CHAT=$CHAT" || return 1
}
scr_delivery_email() {
    local host port user pass from to default=''
    warn 'Use an email account made only for this, not your main one: its password is kept on this server.'
    info 'Gmail and some others need an "app password" (Google Account, Security, App passwords), not your usual password.'
    delivery_ask 'SMTP server, such as smtp.example.com (Enter = cancel): ' delivery_valid_host 'A server name: letters, digits, dots and dashes.' || return 2
    host=$REPLY
    info 'Port 465 protects the connection from the start; any other port starts TLS first (STARTTLS). Nothing is sent without it.'
    delivery_ask 'Port (Enter = 587): ' delivery_valid_port 'A number from 1 to 65535.' 587 || return 2
    port=$((10#$REPLY))
    delivery_ask 'User name, often the whole address (Enter = cancel): ' delivery_valid_user 'The user name your provider gave.' || return 2
    user=$REPLY
    delivery_ask_secret 'Password (not shown; Enter = cancel): ' || return 2
    pass=$REPLY
    delivery_valid_secret "$pass" || { warn 'The password holds a character that cannot be saved.'; return 1; }
    if delivery_valid_address "$user"; then default=$user; fi
    delivery_ask "Send from this address${default:+ (Enter = $default)}: " delivery_valid_address 'An address such as backups@example.com.' "$default" || return 2
    from=$REPLY
    delivery_ask "Send to this address (Enter = $from): " delivery_valid_address 'An address such as me@example.com.' "$from" || return 2
    to=$REPLY
    act_delivery_save email "EMAIL_HOST=$host" "EMAIL_PORT=$port" "EMAIL_USER=$user" "EMAIL_PASS=$pass" "EMAIL_FROM=$from" "EMAIL_TO=$to" || return 1
}
scr_delivery_rclone() {
    local conf=/root/.config/rclone/rclone.conf line folder
    local -a remotes=()
    if ! command -v rclone >/dev/null; then
        warn 'rclone is not installed, and this tool does not install it for you.'
        info 'Install it: sudo apt install rclone'
        info 'Then connect a storage service, on this server: sudo rclone config. It gives the connection a name, such as "drive".'
        return 2
    fi
    if [[ ! -f $conf ]]; then
        info 'rclone keeps its connections in a settings file, and this server has none in the usual place. Make one with: sudo rclone config'
        delivery_ask 'The rclone settings file, a full path (Enter = cancel): ' delivery_valid_path 'A full path that starts with /.' || return 2
        conf=$REPLY
        [[ -f $conf ]] || { warn "$conf is not a file."; return 2; }
    fi
    while IFS= read -r line; do
        [[ $line =~ ^[A-Za-z0-9_.-]{1,64}:$ ]] && remotes+=("$line")
    done < <(timeout 20 rclone --config "$conf" listremotes 2>/dev/null)
    if (( ${#remotes[@]} == 0 )); then
        warn 'rclone has no connection yet. Make one on this server: sudo rclone config'
        return 2
    fi
    choose_one 'Which connection gets the backups?' "${remotes[@]}" || { cancelled; return 2; }
    line=${remotes[CHOSEN - 1]}
    delivery_ask 'Folder in it (Enter = darban): ' delivery_valid_folder 'Letters, digits, dots, dashes and slashes; no "..".' darban || return 2
    folder=$REPLY
    act_delivery_save rclone "RCLONE_REMOTE=$line$folder" "RCLONE_CONF=$conf" || return 1
}
delivery_setup() {
    # delivery_setup <sender>: its screen; when the test did not work, the owner may enter the values again, or cancel.
    local rc
    while :; do
        rc=0
        "scr_delivery_$1" || rc=$?
        if (( rc != 1 )); then return 0; fi
        choose_one 'The test did not work.' 'Enter the values again' 'Cancel' || { cancelled; return 0; }
        if (( CHOSEN != 1 )); then info 'Cancelled. Nothing was changed.'; return 0; fi
    done
}
scr_delivery_one() {
    # scr_delivery_one <sender>
    local sender=$1
    if delivery_on "$sender"; then
        choose_one "$(delivery_label "$sender") is on." 'Send a test file' 'Change the settings' 'Turn it off' || { cancelled; return 0; }
        case $CHOSEN in
            1) act_delivery_test "$sender" || true ;;
            2) delivery_setup "$sender" ;;
            3) confirm_choice "Turn off $(delivery_label "$sender") and delete its settings?" 'No, keep it' 'Turn it off' normal || { cancelled; return 0; }
               act_delivery_off "$sender" || true ;;
        esac
    else
        delivery_setup "$sender"
    fi
}
draw_delivery() {
    clear_screen
    title_bar 'Send backups elsewhere'
    printf ' %sEach new backup is sent after it is made. Only the encrypted file leaves this server; the message holds the server name, the time and a checksum, no client names.%s\n' "$C_DIM" "$C_RESET" || true
    if ! backup_recipient >/dev/null 2>&1; then
        printf ' %s%s No backup key is set, so no backup is made by itself, and nothing is sent by itself. Set one first: Maintenance %s 4%s\n' "$C_YELLOW" "$S_WARN" "$S_CRUMB" "$C_RESET" || true
    fi
    menu_item 1 "$(printf '%-24s %s' 'Telegram' "$(delivery_state telegram)")"
    menu_item 2 "$(printf '%-24s %s' 'Email' "$(delivery_state email)")"
    menu_item 3 "$(printf '%-24s %s' 'Cloud storage (rclone)' "$(delivery_state rclone)")"
    menu_item 4 'Send the newest backup now'
    menu_item 0 'Back'
    hr
}
delivery_menu() {
    local redraw=1
    while :; do
        if (( redraw )); then draw_delivery || true; fi
        redraw=1
        ask 'Choose [0-4, Enter = back]: ' || return 0
        case $REPLY in
            1) menu_action 'Telegram' scr_delivery_one telegram ;;
            2) menu_action 'Email' scr_delivery_one email ;;
            3) menu_action 'Cloud storage (rclone)' scr_delivery_one rclone ;;
            4) menu_action 'Send the newest backup now' act_delivery_send_now ;;
            0|'') return 0 ;;
            *) warn "Unknown option \"$REPLY\". Enter a number from 0 to 4."; redraw=0 ;;
        esac
    done
}
