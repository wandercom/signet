#!/bin/bash -p
# Exercise the actual shell functions. Only emulate system boundaries.
set -euo pipefail
(( EUID != 0 )) || exit 1
here=$(cd "$(dirname "$0")" && pwd)
root=$1
operation=$2
shift 2
[[ $root == /* && $root != / && -d $root && -O $root && -f $root/.fixture ]] || exit 1
# The functions and settings under test, also checked as ShellCheck input.
# shellcheck source-path=SCRIPTDIR source=install.sh disable=SC1091
source "$here/install.sh"
parse_args --dry-run --yes --hostname approve.example.com --binary /usr/bin/true \
    --display-name Example --agent-user alice
# Settings read by the sourced functions; paths() assigns code.
# shellcheck disable=SC2034,SC2154
{
    dry=0
    paths
    receipt=$code/installation
    route_retry=60
    uninstaller=$here/uninstall.sh
}
# shellcheck source-path=SCRIPTDIR source=uninstall.sh disable=SC1091
if [[ $operation == uninstall ]]; then source "$here/uninstall.sh"; fi

terminal_check() { :; }
show_invitation() { [[ ${#invitation} == 64 ]]; say "Fixture invitation shown"; }
chown() {
    if [[ ${stop:-} == receipt && $2 == "$code" ]]; then exit 12; fi
}
# shellcheck disable=SC2154 # paths() assigns data.
mkdir() {
    if [[ $stop == data && ${3:-} == "$data" ]]; then exit 12; fi
    command mkdir "$@"
}
# shellcheck disable=SC2154 # paths() assigns plist.
chmod() {
    if [[ ${stop:-} == plist && $2 == "$plist" ]]; then exit 12; fi
    command chmod "$@"
}
# A fake clock: sleeping advances it instantly, so expiry tests run fast.
now() {
    if [[ -f $root/clock ]]; then cat "$root/clock"; else date +%s; fi
}
sleep() {
    local current
    current=$(now)
    echo "$(( current + $1 ))" > "$root/clock"
}
pgrep() {
    if [[ -f $root/busy ]]; then return 0; fi
    if [[ -f $root/unknown ]]; then return 2; fi
    return 1
}
curl() {
    local page=${!#} limit=
    if [[ $page != "https://approve.example.com/"* ]]; then
        # Local health check.
        [[ $stop != timeout ]]; return
    fi
    [[ $1 == -q && "$*" == *"--max-redirs 0"* &&
       "$*" != *"--location"* && "$*" != *"-L"* && "$*" != *"$invitation"* ]] || return 9
    # Enrollment is asked with an empty POST, the page with a GET.
    if [[ $page == "https://approve.example.com/" ]]; then [[ "$*" != *"--data"* ]] || return 9
    else [[ "$*" == *" --data  --"* ]] || return 9
    fi
    # No public check may outlast the invitation.
    while (( $# > 1 )); do
        if [[ $1 == --max-time ]]; then limit=$2; fi
        shift
    done
    echo "$limit" >> "$root/route-limits"
    # shellcheck disable=SC2154 # The caller assigns expires.
    (( limit > 0 && $(now) + limit <= expires )) || return 9
    # The enrollment endpoint is gated like the page unless "enroll-open" is set.
    if [[ $page != "https://approve.example.com/" ]]; then
        [[ $page == "https://approve.example.com/api/enroll/begin" ]] || return 9
        if [[ -f $root/enroll-open ]]; then echo '415|'
        else echo '302|https://team.cloudflareaccess.com/cdn-cgi/access/login/approve.example.com'
        fi
        return
    fi
    # Successive page checks follow the scripted responses; the last one repeats.
    local count=0 response
    if [[ -f $root/route-checks ]]; then count=$(cat "$root/route-checks"); fi
    echo "$(( count + 1 ))" > "$root/route-checks"
    if (( count >= ${#responses[@]} )); then count=$(( ${#responses[@]} - 1 )); fi
    response=${responses[count]}
    case $response in
        page) cat "$here/../../crates/signet/src/authority/owner/assets/index.html"; echo '200|' ;;
        slow) sleep 6; echo '302|https://team.cloudflareaccess.com/cdn-cgi/access/login/approve.example.com' ;;
        access) echo '302|https://team.cloudflareaccess.com/cdn-cgi/access/login/approve.example.com' ;;
        other) echo '302|https://outside.invalid/' ;;
        broken) echo '502|' ;;
        managed-oauth) echo '401|' ;;
        dns) return 6 ;;
        connect) return 7 ;;
        timeout) sleep "$limit"; return 28 ;;
        large) return 63 ;;
        tls) return 60 ;;
        reset) return 56 ;;
        *) return 9 ;;
    esac
}
# shellcheck disable=SC2154 # parse_args() assigns role.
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
# shellcheck disable=SC2154 # paths() assigns bin.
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
# shellcheck disable=SC2154 # paths() assigns bin and service.
as_user() {
    shift
    if [[ $1 == "$bin" ]]; then
        [[ $stop != bootstrap ]] || return 1
        if [[ $stop == bootstrap-error ]]; then
            # Like signet: a JSON error on stdout. The extra member must never be printed.
            printf '{"ok":false,"error":"owner state already exists","invitation":"private-sentinel"}\n'
            return 1
        fi
        mkdir "$service"
        touch "$service"/{owner.seed,trust.json,owner.json,authority.sqlite,executor.seed}
        head -c 32 /dev/zero > "$service/agent.seed"
        [[ $stop != state ]] || return 1
        printf '{"invitation":"%064d","expires_at":%s}\n' 0 "$(( $(now) + 900 ))"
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
elif [[ $operation == route || $operation == route-ending || $operation == route-short ]]; then
    # Arguments: the scripted public responses, in order.
    stop=route
    responses=("$@")
    # Read by check_route.
    # shellcheck disable=SC2034
    {
        invitation=private-sentinel
        expiry_local=deadline
        # "route-ending" ends 4 seconds into the second round of a failing check.
        expires=$(( $(now) + 300 ))
        if [[ $operation == route-ending ]]; then expires=$(( $(now) + 74 )); fi
        # "route-short" lasts 9 seconds, less than one full check.
        if [[ $operation == route-short ]]; then expires=$(( $(now) + 9 )); fi
    }
    check_route
elif [[ $operation == confirm ]]; then
    confirm_host <<< "$1"
else
    # Arguments: the stop point, then optional scripted public responses.
    # By default Access gates the route, or the owner page is open for "anonymous".
    stop=$1
    shift
    if (( $# )); then responses=("$@")
    elif [[ $stop == anonymous ]]; then responses=(page)
    else responses=(access)
    fi
    mkdir -p "$root"/{private/var/log,Library/LaunchDaemons,usr/local,Users,Groups,home}
    set -E
    trap 'echo "Failure line $LINENO in ${FUNCNAME[0]:-main}" >&2' ERR
    install_steps
fi
