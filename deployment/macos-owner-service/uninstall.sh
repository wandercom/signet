#!/bin/bash -p
set -euo pipefail
umask 077
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
fail() { printf 'Uninstall stopped: %s\n' "$*" >&2; exit 1; }
validate_tree() {
    (( EUID != 0 )) || [[ $data == /usr/local/var/signet-owner ]] || fail "Unexpected data path"
    # Validate the entire layout before unlinking any service data.
    shopt -s nullglob dotglob
    service=$data/service
    entries=("$data"/*)
    if (( ${#entries[@]} == 0 )); then return; fi
    [[ ${#entries[@]} == 1 &&
       -d $service && ! -L $service && $(stat -f %d "$service") == "$(stat -f %d "$data")" ]] || fail "Unexpected service layout"
    for file in "$service"/*; do
        [[ -f $file && ! -L $file ]] || fail "Unexpected entry in service directory"
        case "${file##*/}" in
            owner.seed|executor.seed|agent.seed|trust.json|owner.json|authority.sqlite|authority.sqlite-wal|authority.sqlite-shm|authority.sqlite-journal) ;;
            *) fail "Unrecognized file in service directory" ;;
        esac
    done
}

delete_tree() {
    validate_tree
    for file in "$service"/*; do rm "$file"; done
    if [[ -d $service ]]; then rmdir "$service"; fi
    rmdir "$data"
}
trusted_dir() {
    local path=$1 mode acl
    [[ -d $path && ! -L $path && -O $path ]] || fail "Expected a root-owned directory at $path"
    mode=$(stat -f %Lp "$path")
    acl=$(ls -lde "$path")
    { (( (8#$mode & 022) == 0 )) && [[ $acl != *" allow "* ]]; } || fail "Unsafe permissions or ACL on $path"
}

present() { [[ -e $1 || -L $1 ]]; }
missing() { printf 'Absent, skipping %s\n' "$1"; }

parse_receipt() {
    [[ -f $receipt && ! -L $receipt && -O $receipt && $(stat -f %Lp "$receipt") == 600 ]] || fail "Missing or unsafe installation receipt"
    {
        read -r host && read -r role && read -r number && read -r user_guid && read -r group_guid
    } < "$receipt" || fail "Incomplete receipt"
    local uuid='^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}$'
    [[ $host =~ ^[a-z0-9][a-z0-9.-]+$ && $role =~ ^[a-zA-Z_][a-zA-Z0-9_-]{0,30}$ &&
       $number =~ ^4[0-9][0-9]$ && $user_guid =~ $uuid && $group_guid =~ $uuid ]] || fail "Invalid receipt"
}

# A record can have a GeneratedUID before dscl sets its numeric attributes.
check_record() {
    local kind=$1 guid=$2 names record attr value
    names=$(dscl . -list "/$kind") || fail "Cannot enumerate $kind"
    if ! grep -Fxq "$role" <<< "$names"; then
        missing "/$kind/$role" >&2
        printf no
        return
    fi
    record=$(dscl . -read "/$kind/$role") || fail "Cannot read $kind identity"
    grep -Fxq "GeneratedUID: $guid" <<< "$record" || fail "Changed $kind GUID"
    for attr in UniqueID PrimaryGroupID; do
        value=$(awk -v key="$attr:" '$1==key {print $2}' <<< "$record")
        [[ -z $value || $value == "$number" ]] || fail "Changed $kind $attr"
    done
    printf yes
}

loaded() { launchctl print "system/$job" >/dev/null 2>&1; }
stop_job() {
    local attempt
    if loaded; then
        if ! present "$plist"; then
            grep -Eq '^plist [0-9]+:[0-9]+$' "$receipt" || fail "No record of a daemon"
        fi
        launchctl print "system/$job" | awk -v p="$plist" '
            $1=="path" && $2=="=" && $3==p {ok=1}
            END {exit !ok}' || fail "Unrecognized loaded daemon"
        printf 'Stopping %s\n' "$job"
        launchctl bootout "system/$job"
    else
        missing "$job"
    fi
    for ((attempt=0; attempt<20; attempt++)); do
        if ! loaded; then
            if [[ $user == no ]]; then return; fi
            if pgrep -u "$number" >/dev/null; then :
            elif [[ $? == 1 ]]; then return 0
            else fail "Cannot check service processes"
            fi
        fi
        sleep 1
    done
    fail "Service still active"
}

as_user() {
    local account=$1
    shift
    /usr/bin/sudo -n -u "$account" -- /usr/bin/env -i PATH="$PATH" HOME=/var/empty "$@"
}

agent_files() {
    local login uid home inode
    if ! present "$code/agent"; then missing "agent handoff"; return; fi
    [[ -f $code/agent && -O $code/agent && ! -L $code/agent ]] || fail "Unsafe agent receipt"
    {
        read -r login && read -r uid && IFS= read -r home && read -r inode
    } < "$code/agent" || fail "Invalid agent receipt"
    [[ $uid =~ ^[0-9]+$ && $uid -ge 500 && $(id -u "$login") == "$uid" &&
       $(dscl . -read "/Users/$login" NFSHomeDirectory) == "NFSHomeDirectory: $home" ]] || fail "Login identity changed"
    # Never operate in a writable login home as root.
    # shellcheck disable=SC2016
    as_user "$login" /bin/bash -peu -c '
        dir=$1/.config/signet-agent
        [[ ! -L $1 && ! -L $1/.config && ! -L $dir ]]
        if [[ ! -e $dir ]]; then echo "Absent, skipping $dir"; exit 0; fi
        cd "$dir"
        [[ -O . && $(stat -f %d:%i .) == "$2" ]]
        shopt -s dotglob nullglob
        for file in *; do
            [[ -f $file && ! -L $file && -O $file && ( $file == trust.json || $file == agent.seed ) ]]
        done
        if [[ $3 == remove ]]; then
            for file in agent.seed trust.json; do
                if [[ -f $file ]]; then rm "$file"; else echo "Absent, skipping $file"; fi
            done
            cd ..
            rmdir signet-agent
        fi
    ' agent "$home" "$inode" "$1" || fail "Agent directory changed or could not be removed"
}

verify_path() {
    local inode
    if grep -Fxq 'version 2' "$receipt"; then
        inode=$(stat -f %d:%i "$2")
        grep -Fxq "$1 $inode" "$receipt" || fail "Unrecognized installation path $2"
    fi
}

check_file() {
    if ! present "$1"; then missing "$1"; return; fi
    verify_path "$3" "$1"
    [[ -f $1 && ! -L $1 && ( -O $1 || $(stat -f %u "$1") == "$2" ) ]] || fail "Unexpected file $1"
}
remove_file() {
    if present "$1"; then printf 'Removing %s\n' "$1"; rm "$1"; fi
}

uninstall() {
    local delete=0 user group dir service_log
    if (( $# )); then
        [[ $# == 2 && $1 == --delete-data ]] || fail "Usage: $0 [--delete-data HOST]"
        delete=1
    fi
    for dir in "$root/usr" "$root/usr/local" "$root/Library" "$root/Library/LaunchDaemons" \
               "$root/private" "$root/private/var" "$root/private/var/log"; do
        trusted_dir "$dir"
    done
    for dir in "$root/usr/local/libexec" "$root/usr/local/var"; do
        if present "$dir"; then trusted_dir "$dir"; fi
    done
    if ! present "$code"; then
        if present "$data" || present "$plist" || present "$log" || loaded; then fail "Missing installation receipt"; fi
        missing "$code"
        return
    fi
    trusted_dir "$code"
    parse_receipt
    if (( delete )); then [[ $2 == "$host" ]] || fail "Hostname does not match"; fi
    if present "$data"; then
        verify_path data "$data"
        [[ -d $data && ! -L $data && ( -O $data || $(stat -f %u "$data") == "$number" ) &&
           $(stat -f %d "$data") == "$(stat -f %d "$root/usr/local/var")" ]] || fail "Unexpected data path"
        if (( delete )); then validate_tree; fi
    else
        missing "$data"
    fi
    if present "$code/retained"; then
        if present "$data"; then trusted_dir "$data"; fi
        if present "$plist" || present "$code/signet" || loaded; then fail "Unexpected active installation"; fi
    else
        user=$(check_record Users "$user_guid")
        group=$(check_record Groups "$group_guid")
        check_file "$plist" "$EUID" plist
        check_file "$code/signet" "$EUID" binary
        if grep -Fxq 'version 2' "$receipt"; then
            service_log=$log
        else
            service_log=$code/owner.log
        fi
        check_file "$service_log" "$number" log
        agent_files check
        stop_job
        if present "$data"; then
            chown root:wheel "$data"
            chmod 0700 "$data"
            trusted_dir "$data"
        fi
        remove_file "$plist"
        remove_file "$code/signet"
        remove_file "$service_log"
        if present "$code/agent"; then agent_files remove; rm "$code/agent"; fi
        if [[ $user == yes ]]; then dscl . -delete "/Users/$role"; fi
        if [[ $group == yes ]]; then dscl . -delete "/Groups/$role"; fi
        if present "$data"; then : > "$code/retained"; fi
    fi
    if present "$data"; then
        if (( ! delete )); then
            printf 'Preserved %s behind a root-only directory with its receipt.\n' "$data"
            return
        fi
        printf 'Permanently removing signer, passkeys and database for %s\n' "$host"
        delete_tree
    fi
    remove_file "$code/retained"
    rm "$receipt"
    rmdir "$code"
}

# Tests source only as a non-root user. Never take a path override from the environment.
if [[ ${BASH_SOURCE[0]} != "$0" ]]; then
    (( EUID != 0 )) || exit 1
    return
fi
[[ $EUID == 0 && $(uname -s) == Darwin ]] || fail "Run with sudo on macOS"
cd /
readonly root='' code=/usr/local/libexec/signet-owner data=/usr/local/var/signet-owner
readonly job=tools.signet.owner receipt=$code/installation
readonly plist=/Library/LaunchDaemons/$job.plist log=/private/var/log/$job.log
uninstall "$@"
