#!/bin/bash -p
# Exercise the actual shell functions. Only emulate system boundaries.
set -euo pipefail
(( EUID != 0 )) || exit 1
here=$(cd "$(dirname "$0")" && pwd)
root=$1
operation=$2
shift 2
[[ $root == /* && $root != / && -d $root && -O $root && -f $root/.fixture ]] || exit 1
source "$here/install.sh"
parse_args --dry-run --yes --hostname approve.example.com --binary /usr/bin/true \
    --display-name Example --agent-user alice
dry=0
paths
receipt=$code/installation
uninstaller=$here/uninstall.sh
if [[ $operation == uninstall ]]; then source "$here/uninstall.sh"; fi

terminal_check() { :; }
show_invitation() { [[ ${#invitation} == 64 ]]; say "Fixture invitation shown"; }
chown() {
    if [[ ${stop:-} == receipt && $2 == "$code" ]]; then exit 12; fi
}
mkdir() {
    if [[ $stop == data && ${3:-} == "$data" ]]; then exit 12; fi
    command mkdir "$@"
}
chmod() {
    if [[ ${stop:-} == plist && $2 == "$plist" ]]; then exit 12; fi
    command chmod "$@"
}
sleep() { :; }
pgrep() {
    if [[ -f $root/busy ]]; then return 0; fi
    if [[ -f $root/unknown ]]; then return 2; fi
    return 1
}
curl() {
    # An install with stop "anonymous" reaches the owner page without Access.
    if [[ $operation != route && ( $stop != anonymous || ${!#} != "https://approve.example.com/" ) ]]; then
        [[ $stop != timeout ]]; return
    fi
    [[ $1 == -q && ${!#} == "https://approve.example.com/" && "$*" == *"--max-redirs 0"* &&
       "$*" != *"--location"* && "$*" != *"-L"* && "$*" != *"$invitation"* ]] || return 9
    case $stop in
        page|anonymous) cat "$here/../../crates/signet/src/authority/owner/assets/index.html"; echo '200|' ;;
        access) echo '302|https://team.cloudflareaccess.com/cdn-cgi/access/login/approve.example.com' ;;
        other) echo '302|https://outside.invalid/' ;;
        broken) echo '502|' ;;
        dns) return 6 ;;
        connect) return 7 ;;
    esac
}
id() {
    if [[ ${2:-} == alice ]]; then echo 501
    elif [[ -f $root/Users/$role ]]; then echo 497
    else return 1
    fi
}
dscl() {
    if [[ $1 == /Search ]]; then echo "other 499"; echo "third 498"; return; fi
    case $2 in
        -list) ls -1 "$root$3" ;;
        -read)
            if [[ $3 == /Users/alice ]]; then echo "NFSHomeDirectory: $root/home"
            else cat "$root$3"
            fi ;;
        -create)
            if [[ $stop == "$3/$4" ]]; then exit 12; fi
            printf '%s: %s\n' "$4" "$5" >> "$root$3" ;;
        -delete) rm "$root$3" ;;
        *) exit 2 ;;
    esac
}
launchctl() {
    case $1 in
        print) [[ -f $root/loaded ]] || return 1
               printf 'path = %s\npid = 123\n' "$plist" ;;
        bootstrap) [[ $stop != load ]] || exit 12; touch "$root/loaded" ;;
        bootout) rm "$root/loaded" ;;
    esac
}
install() {
    if [[ $8 == "$bin" ]]; then
        [[ $stop != binary ]] || exit 12
        cp "$7" "$8"
    else
        [[ $stop != log ]] || exit 12
        : > "$8"
    fi
    chmod "$6" "$8"
}
lsof() {
    [[ -f $root/loaded ]] || return 1
    [[ $stop != listener ]] || return 1
    printf 'p123\nn127.0.0.1:4322\n'
}
as_user() {
    shift
    if [[ $1 == "$bin" ]]; then
        [[ $stop != bootstrap ]] || return 1
        mkdir "$service"
        touch "$service"/{owner.seed,trust.json,owner.json,authority.sqlite,executor.seed}
        head -c 32 /dev/zero > "$service/agent.seed"
        [[ $stop != state ]] || return 1
        printf '{"invitation":"%064d","expires_at":%s}\n' 0 "$(( $(date +%s) + 900 ))"
    elif [[ ${5:-} == verify ]]; then
        [[ $stop != isolation ]]
    elif [[ $1 == /bin/cat && $2 == "$service/$stop" ]]; then
        return 1
    else
        "$@"
    fi
}
if [[ $operation == uninstall ]]; then
    uninstall "$@"
elif [[ $operation == route ]]; then
    stop=$1
    invitation=private-sentinel
    expiry_local=deadline
    check_route
elif [[ $operation == confirm ]]; then
    confirm_host <<< "$1"
else
    stop=$1
    mkdir -p "$root"/{private/var/log,Library/LaunchDaemons,usr/local,Users,Groups,home}
    set -E
    trap 'echo "Failure line $LINENO in ${FUNCNAME[0]:-main}" >&2' ERR
    install_steps
fi
