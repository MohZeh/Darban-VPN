#!/usr/bin/env bash
# Terminal presentation and prompts, shared by the manager and the server setup.

# A root tool holding CA access should not stay open unattended.
IDLE_TIMEOUT=900
# Exit status of an action subshell closed by the idle timeout.
RC_IDLE=11
DARBAN_INT=0

# ---------- terminal presentation ----------
UI_TTY=0
[[ -t 0 && -t 1 ]] && UI_TTY=1
UI_CLEAR=$UI_TTY
UI_WIDTH=72
C_RESET='' C_BOLD='' C_DIM='' C_RED='' C_GREEN='' C_YELLOW='' C_CYAN='' C_BLUE='' C_MAGENTA='' C_UNDERLINE='' C_REVERSE=''
# What each color means. Code uses these roles, so one meaning always has one color:
#   title and keys cyan, groups and values blue, labels and hints dim, what to type or do magenta,
#   success green, warning yellow, error and danger red. Every message keeps its symbol and its words too,
#   so nothing depends on color alone, and NO_COLOR or a pipe loses nothing.
C_TITLE='' C_GROUP='' C_KEY='' C_VALUE='' C_LABEL='' C_HINT='' C_INFO='' C_CMD='' C_LINK='' C_DANGER='' C_SECRET=''
S_OK='+' S_BAD='x' S_WARN='!' S_URGENT='!!' S_INFO='-' S_LINE='-' S_DOT='*' S_SEP='|' S_ARROW='->' S_ELL='...' S_CRUMB='>' S_POINTER='>' S_UPDOWN='Up/Down'
# 1 while a choice prompt has the terminal, 2 while ask_line reads a line from it.
UI_CHOOSING=0
UI_SAVED_STTY=''
ui_init() {
    local cols
    # Colors only on a real terminal, and never when NO_COLOR is set (https://no-color.org).
    if (( UI_TTY )) && [[ -z ${NO_COLOR:-} && ${TERM:-dumb} != dumb ]]; then
        # The eight basic colors only: each terminal shows them in its own theme, light or dark.
        C_RESET=$'\e[0m' C_BOLD=$'\e[1m' C_DIM=$'\e[2m' C_RED=$'\e[31m' C_GREEN=$'\e[32m' C_YELLOW=$'\e[33m' C_CYAN=$'\e[36m' C_REVERSE=$'\e[7m'
        C_BLUE=$'\e[34m' C_MAGENTA=$'\e[35m' C_UNDERLINE=$'\e[4m'
        C_TITLE=$C_BOLD$C_CYAN C_GROUP=$C_BOLD$C_BLUE C_KEY=$C_BOLD$C_CYAN C_VALUE=$C_BLUE C_LABEL=$C_DIM C_HINT=$C_DIM
        C_INFO=$C_BLUE C_CMD=$C_BOLD$C_MAGENTA C_LINK=$C_CYAN$C_UNDERLINE C_DANGER=$C_RED
        # A password is something the person types, so it takes that color, and bold so it cannot be missed.
        C_SECRET=$C_BOLD$C_MAGENTA
    fi
    # Box/check symbols only when the locale is UTF-8 (e.g. PuTTY with a legacy charset shows garbage).
    if [[ ${LC_ALL:-${LC_CTYPE:-${LANG:-}}} =~ [Uu][Tt][Ff]-?8 ]]; then
        S_OK='✓' S_BAD='✗' S_URGENT='‼' S_INFO='•' S_LINE='─' S_DOT='●' S_SEP='·' S_ARROW='→' S_ELL='…' S_CRUMB='›' S_POINTER='❯' S_UPDOWN='↑/↓'
    fi
    cols=$(tput cols 2>/dev/null || echo 80)
    [[ $cols =~ ^[0-9]+$ ]] || cols=80
    UI_WIDTH=$(( cols < 40 ? 40 : cols > 72 ? 72 : cols ))
}
cmd() {
    # cmd <text>: a command to type, inside a sentence: "type $(cmd sudo darban)".
    printf '%s%s%s' "$C_CMD" "$*" "$C_RESET" || true
}
with_action() {
    # What follows the arrow is the thing to do, a command or a menu path, and gets the color for that.
    local text=$1
    if [[ -n $C_CMD && $text == *" $S_ARROW "* ]]; then
        printf '%s %s %s%s%s' "${text%%" $S_ARROW "*}" "$S_ARROW" "$C_CMD" "${text#*" $S_ARROW "}" "$C_RESET" || true
    else
        printf '%s' "$text" || true
    fi
}
say() { printf '%s\n' "$*" || true; }
info() { printf '%s%s%s %s\n' "$C_INFO" "$S_INFO" "$C_RESET" "$(with_action "$*")" || true; }
ok() { printf '%s%s%s %s\n' "$C_GREEN" "$S_OK" "$C_RESET" "$(with_action "$*")" || true; }
warn() { printf '%s%s WARNING:%s %s\n' "$C_YELLOW" "$S_WARN" "$C_RESET" "$(with_action "$*")" >&2 || true; }
fail() { printf '%s%s ERROR:%s %s\n' "$C_RED" "$S_BAD" "$C_RESET" "$(with_action "$*")" >&2 || true; }
urgent() { printf '%s%s%s URGENT:%s %s\n' "$C_BOLD" "$C_RED" "$S_URGENT" "$C_RESET" "$(with_action "$*")" >&2 || true; }
darban_error() { fail "$*"; }
bullet() { printf '    %s%s%s %s\n' "$C_INFO" "$S_INFO" "$C_RESET" "$(with_action "$*")" || true; }
kv() {
    # The label quiet, the value in its color; a value that brings its own colors keeps them.
    if [[ $2 == *$'\e'* ]]; then
        printf '  %s%-9s%s %s\n' "$C_LABEL" "$1" "$C_RESET" "$2" || true
    else
        printf '  %s%-9s%s %s%s%s\n' "$C_LABEL" "$1" "$C_RESET" "$C_VALUE" "$2" "$C_RESET" || true
    fi
}
hr() {
    local line
    printf -v line '%*s' "$UI_WIDTH" ''
    printf '%s%s%s\n' "$C_DIM" "${line// /$S_LINE}" "$C_RESET" || true
}
section() { printf '%s %s%s\n' "$C_TITLE" "$1" "$C_RESET" || true; hr; }
copy_to_clipboard() {
    # OSC 52: the terminal on the user's own computer puts the text on its clipboard, over SSH too.
    # Nothing comes back, so nothing here can know whether the terminal allowed it.
    local data
    data=$(printf '%s' "$1" | base64 | tr -d '\n') || return 1
    printf '\e]52;c;%s\a' "$data" || return 1
}
clear_screen() {
    # Cursor home + clear visible screen only; scrollback is kept so earlier commands can still be copied.
    if (( UI_CLEAR )); then printf '\e[H\e[2J' || true; fi
}
emit() {
    # Long output goes through a pager on a terminal; short output is printed as is.
    local text=$1 rows
    rows=$(tput lines 2>/dev/null || echo 24)
    [[ $rows =~ ^[0-9]+$ ]] || rows=24
    if (( UI_TTY )) && command -v less >/dev/null && (( $(printf '%s' "$text" | wc -l) > rows - 4 )); then
        printf '%s' "$text" | less -FRX || true
    else
        printf '%s' "$text" || true
    fi
}
audit() {
    # Who did what and when, in the system journal (journalctl -t darban).
    logger -t darban -p authpriv.notice -- "by ${DARBAN_JOB_ACTOR:-${SUDO_USER:-$(id -un 2>/dev/null || echo root)}}: $*" 2>/dev/null || true
}

# ---------- input ----------
FA_DIGITS=(۰ ۱ ۲ ۳ ۴ ۵ ۶ ۷ ۸ ۹)
AR_DIGITS=(٠ ١ ٢ ٣ ٤ ٥ ٦ ٧ ٨ ٩)
normalize_reply() {
    # Persian/Arabic-Indic digits (typed with a Persian keyboard layout) become ASCII; outer spaces are trimmed.
    local i
    for i in 0 1 2 3 4 5 6 7 8 9; do
        REPLY=${REPLY//${FA_DIGITS[i]}/$i}
        REPLY=${REPLY//${AR_DIGITS[i]}/$i}
    done
    trim_reply
}
trim_reply() {
    REPLY=${REPLY#"${REPLY%%[![:space:]]*}"}
    REPLY=${REPLY%"${REPLY##*[![:space:]]}"}
}
idle_exit() {
    printf '\n' || true
    warn "No input for $((IDLE_TIMEOUT / 60)) minutes; closing the manager."
    if (( BASH_SUBSHELL > 0 )); then exit "$RC_IDLE"; fi
    exit 0
}
esc_alone() {
    # After an Esc byte. 0: it was the key Esc. 1: it began another key, such as an arrow, which is read to its end here,
    # so that nothing of it is left to be taken as typed.
    local key
    IFS= read -rsn1 -t 0.05 key || return 0
    case $key in
        ''|$'\e') return 0 ;;
        '['|O) while IFS= read -rsn1 -t 0.05 key && [[ $key != [[:alpha:]~^@] ]]; do :; done ;;
    esac
    return 1
}
line_backspace() {
    # line_backspace <hidden or ''>: takes the last letter off REPLY, and off the screen.
    local letter='ی'
    # Without a UTF-8 locale a letter comes as its bytes: the ones after the first go with it.
    while (( ${#letter} > 1 )) && [[ $REPLY == *[$'\x80'-$'\xbf'] ]]; do REPLY=${REPLY%?}; done
    REPLY=${REPLY%?}
    if [[ -z $1 ]]; then printf '\b \b' >&2 || true; fi
}
ask_line() {
    # ask_line <prompt> [hidden] [seconds]: one line into REPLY, as it was typed; hidden shows nothing of it. Returns 1 on
    # Esc, Ctrl+D or EOF, and more than 128 when no key came for that long (IDLE_TIMEOUT). On a terminal the line is read
    # key by key, since "read -r" gives Esc to nobody: with readline, Ctrl+C would not end a prompt of the menu. The
    # terminal is changed before the prompt is seen, so no key is shown twice; ui_restore puts it back on every way out.
    local prompt=$1 hidden=${2:-} seconds=${3:-$IDLE_TIMEOUT} key rc=0
    REPLY=''
    if (( ! UI_TTY )) || [[ ! -t 2 ]] || ! UI_SAVED_STTY=$(stty -g 2>/dev/null); then
        if [[ -z $hidden ]]; then IFS= read -r -t "$seconds" -p "$prompt" REPLY || rc=$?; return "$rc"; fi
        IFS= read -rs -t "$seconds" -p "$prompt" REPLY || rc=$?
        printf '\n' >&2 || true
        return "$rc"
    fi
    UI_CHOOSING=2
    stty -echo -icanon min 1 time 0 2>/dev/null || true
    printf '%s' "$prompt" >&2 || true
    while :; do
        key=''
        IFS= read -rsn1 -t "$seconds" key || { rc=$?; break; }
        case $key in
            ''|$'\r') break ;;
            $'\x04') rc=1; break ;;
            $'\e') if esc_alone; then rc=1; break; fi ;;
            $'\x7f'|$'\b') if [[ -n $REPLY ]]; then line_backspace "$hidden"; fi ;;
            # Ctrl+U takes the whole line away, and Ctrl+W the last word, as the terminal itself does.
            $'\x15') while [[ -n $REPLY ]]; do line_backspace "$hidden"; done ;;
            $'\x17')
                while [[ $REPLY == *[[:space:]] ]]; do line_backspace "$hidden"; done
                while [[ $REPLY == *[![:space:]] ]]; do line_backspace "$hidden"; done ;;
            $'\t') REPLY+=$key; if [[ -z $hidden ]]; then printf ' ' >&2 || true; fi ;;
            [[:cntrl:]]) ;;
            *) REPLY+=$key; if [[ -z $hidden ]]; then printf '%s' "$key" >&2 || true; fi ;;
        esac
    done
    ui_restore
    if (( rc <= 128 )); then printf '\n' >&2 || true; fi
    if (( rc )); then REPLY=''; fi
    return "$rc"
}
ask() {
    # Sets REPLY. Returns 1 on Esc, Ctrl+D/EOF or Ctrl+C (at a menu prompt); exits after IDLE_TIMEOUT.
    local rc=0
    DARBAN_INT=0
    ask_line "$C_BOLD$1$C_RESET" || rc=$?
    if (( DARBAN_INT )); then DARBAN_INT=0; printf '\n' || true; return 1; fi
    if (( rc > 128 )); then idle_exit; fi
    normalize_reply
    return "$rc"
}
cancelled() { info 'Cancelled; nothing changed.'; }
prompt_valid() {
    # prompt_valid <prompt> <validator> <hint>: re-asks until valid; empty input, Esc or EOF cancels.
    local prompt=$1 validator=$2 hint=$3
    while :; do
        if ! ask "$prompt" || [[ -z $REPLY ]]; then cancelled; return 1; fi
        if "$validator" "$REPLY"; then return 0; fi
        warn "$hint"
    done
}
ui_restore() {
    # Runs on every way out of a prompt, including Ctrl+C and the idle timeout.
    if (( UI_CHOOSING )); then
        if (( UI_CHOOSING == 1 )); then printf '\e[?7h\e[?25h' || true; fi
        UI_CHOOSING=0
        if [[ -n $UI_SAVED_STTY ]]; then stty "$UI_SAVED_STTY" 2>/dev/null || true; fi
    fi
}
choice_row() {
    # choice_row <number> <label> <color> <selected>. Long labels are cut, never wrapped: redrawing counts lines.
    local label=${2:0:UI_WIDTH-8}
    if (( $4 )); then
        printf '\r\e[K %s%s %s  %s %s\n' "$C_BOLD$3$C_REVERSE" "$S_POINTER" "$1" "$label" "$C_RESET" || true
    else
        printf '\r\e[K   %s%s%s  %s%s%s\n' "$C_DIM" "$1" "$C_RESET" "$3" "$label" "$C_RESET" || true
    fi
}
choice_hint() {
    # What Enter does right now, and exactly how to choose something else. Three rows: redrawing counts them.
    printf '\r\e[K %sEnter: %s%s\n' "$C_BOLD" "${1:0:UI_WIDTH-10}" "$C_RESET" || true
    printf '\r\e[K %sAnother option: press %s or its number, then Enter%s\n' "$C_DIM" "$S_UPDOWN" "$C_RESET" || true
    printf '\r\e[K %sEsc: Cancel%s\n' "$C_DIM" "$C_RESET" || true
}
confirm_line() {
    # A script or pipe has no arrow keys: 2 or the exact target agrees, and so does y when there is no target.
    local no=$1 yes=$2 target=$3 selected=$4
    say "  1  $no"
    say "  2  $yes"
    ask "Choose [1-2, Enter = $selected]: " || return 1
    if [[ -z $REPLY ]]; then [[ $selected == 2 ]]; return; fi
    if [[ $REPLY == 2 || ( -n $target && $REPLY == "$target" ) ]]; then return 0; fi
    if [[ -z $target ]] && [[ ${REPLY,,} == y || ${REPLY,,} == yes ]]; then return 0; fi
    if [[ $REPLY != 1 && ${REPLY,,} != n && ${REPLY,,} != no ]]; then warn "Not confirmed: you typed \"$REPLY\" (keyboard layout?)."; fi
    return 1
}
confirm_choice() {
    # confirm_choice <question> <no-label> <yes-label> <danger|caution|normal> [target] [default].
    # Returns 0 only when option 2 is confirmed with Enter. Moving to it does nothing by itself, so a
    # destructive answer always takes two deliberate key presses. Option 1 is the default and the safe one.
    local question=$1 no=$2 yes=$3 style=$4 target=${5:-} selected=${6:-1} color key rest rc answer=''
    printf '%s%s%s\n' "$C_BOLD" "$question" "$C_RESET" || true
    if (( ! UI_TTY )); then confirm_line "$no" "$yes" "$target" "$selected"; return; fi
    case $style in
        danger) color=$C_RED ;;
        caution) color=$C_YELLOW ;;
        *) color=$C_CYAN ;;
    esac
    UI_SAVED_STTY=$(stty -g 2>/dev/null) || UI_SAVED_STTY=''
    UI_CHOOSING=1
    printf '\e[?25l\e[?7l' || true
    # Keys typed before the question was visible must not answer it.
    if [[ -t 0 ]]; then while IFS= read -rsn1 -t 0.01 key; do :; done; fi
    while [[ -z $answer ]]; do
        if (( selected == 1 )); then
            choice_row 1 "$no" "$C_GREEN" 1
            choice_row 2 "$yes" "$color" 0
        else
            choice_row 1 "$no" "$C_GREEN" 0
            choice_row 2 "$yes" "$color" 1
        fi
        if (( selected == 1 )); then choice_hint "$no"; else choice_hint "$yes"; fi
        rc=0; key=''; DARBAN_INT=0
        IFS= read -rsn1 -t "$IDLE_TIMEOUT" key || rc=$?
        if (( DARBAN_INT )); then answer=cancel
        elif (( rc > 128 )); then ui_restore; idle_exit
        elif (( rc != 0 )); then answer=cancel
        else
            case $key in
                '') answer=$selected ;;
                1|۱|١) selected=1 ;;
                2|۲|٢) selected=2 ;;
                $'\t') selected=$(( 3 - selected )) ;;
                $'\x04') answer=cancel ;;
                $'\e')
                    rest=''
                    IFS= read -rsn2 -t 0.05 rest || true
                    case $rest in
                        '') answer=cancel ;;
                        '[A'|OA) selected=1 ;;
                        '[B'|OB) selected=2 ;;
                    esac ;;
            esac
        fi
        # Back to the first row: redraw in place, or replace the rows with the answer once there is one.
        printf '\e[5A\r' || true
    done
    printf '\e[J' || true
    ui_restore
    if [[ $answer == 2 ]]; then
        printf ' %s%s %s%s\n' "$color" "$S_POINTER" "$yes" "$C_RESET" || true
        return 0
    fi
    if [[ $answer == 1 && $selected == 1 ]]; then
        printf ' %s%s %s%s\n' "$C_GREEN" "$S_POINTER" "$no" "$C_RESET" || true
    fi
    return 1
}
choose_one() {
    # choose_one <question> <option>...: sets CHOSEN to the 1-based answer and returns 0; returns 1 when
    # cancelled. Arrows or digits move, Enter confirms, and the first option is the default.
    local question=$1 selected=1 n i key rest rc digit answer=''
    shift
    local -a options=("$@")
    n=${#options[@]}
    CHOSEN=1
    printf '%s%s%s\n' "$C_BOLD" "$question" "$C_RESET" || true
    if (( ! UI_TTY )); then
        for i in "${!options[@]}"; do say "  $((i + 1))  ${options[i]}"; done
        ask "Choose [1-$n, Enter = 1]: " || return 1
        if [[ -z $REPLY ]]; then return 0; fi
        if [[ $REPLY =~ ^[0-9]+$ ]] && (( 10#$REPLY >= 1 && 10#$REPLY <= n )); then CHOSEN=$((10#$REPLY)); return 0; fi
        warn "\"$REPLY\" is not one of the options."
        return 1
    fi
    UI_SAVED_STTY=$(stty -g 2>/dev/null) || UI_SAVED_STTY=''
    UI_CHOOSING=1
    printf '\e[?25l\e[?7l' || true
    if [[ -t 0 ]]; then while IFS= read -rsn1 -t 0.01 key; do :; done; fi
    while [[ -z $answer ]]; do
        for i in "${!options[@]}"; do
            if (( i + 1 == selected )); then choice_row $((i + 1)) "${options[i]}" "$C_CYAN" 1; else choice_row $((i + 1)) "${options[i]}" '' 0; fi
        done
        choice_hint "${options[selected - 1]}"
        rc=0; key=''; digit=''; DARBAN_INT=0
        IFS= read -rsn1 -t "$IDLE_TIMEOUT" key || rc=$?
        if (( DARBAN_INT )); then answer=cancel
        elif (( rc > 128 )); then ui_restore; idle_exit
        elif (( rc != 0 )); then answer=cancel
        else
            for i in 1 2 3 4 5 6 7 8 9; do
                if [[ $key == "$i" || $key == "${FA_DIGITS[i]}" || $key == "${AR_DIGITS[i]}" ]]; then digit=$i; fi
            done
            # One key chooses a row, so 0 is the tenth: typing 10 ends there too.
            if [[ $key == 0 || $key == "${FA_DIGITS[0]}" || $key == "${AR_DIGITS[0]}" ]]; then digit=10; fi
            case $key in
                '') answer=$selected ;;
                $'\t') selected=$(( selected % n + 1 )) ;;
                $'\x04') answer=cancel ;;
                $'\e')
                    rest=''
                    IFS= read -rsn2 -t 0.05 rest || true
                    case $rest in
                        '') answer=cancel ;;
                        '[A'|OA) if (( selected > 1 )); then selected=$((selected - 1)); fi ;;
                        '[B'|OB) if (( selected < n )); then selected=$((selected + 1)); fi ;;
                    esac ;;
            esac
            if [[ -n $digit ]] && (( digit <= n )); then selected=$digit; fi
        fi
        printf '\e[%dA\r' $((n + 3)) || true
    done
    printf '\e[J' || true
    ui_restore
    if [[ $answer == cancel ]]; then return 1; fi
    CHOSEN=$answer
    printf ' %s%s %s%s\n' "$C_CYAN" "$S_POINTER" "${options[answer - 1]}" "$C_RESET" || true
}
pause() {
    if (( UI_TTY )); then ask "${C_DIM}Press Enter to return to the menu${S_ELL}${C_RESET}" || true; fi
}
no_pause() { exit "$RC_NO_PAUSE"; }
