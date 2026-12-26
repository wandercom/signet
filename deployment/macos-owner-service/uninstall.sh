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
    rmdir "$service" "$data"
}
# Only an unprivileged caller can source the functions for tests.
if [[ ${BASH_SOURCE[0]} != "$0" ]]; then
    (( EUID != 0 )) || exit 1
    return
fi
cd /
[[ $EUID == 0 && $(uname -s) == Darwin ]] || fail "Run with sudo on macOS"
delete=0
if (( $# )); then
    [[ $# == 2 && $1 == --delete-data ]] || fail "Usage: $0 [--delete-data HOST]"
    delete=1
fi

code=/usr/local/libexec/signet-owner
data=/usr/local/var/signet-owner
job=tools.signet.owner
plist=/Library/LaunchDaemons/$job.plist
receipt=$code/installation

trusted_dir() {
    local path=$1 mode acl
    [[ -d $path && ! -L $path && $(stat -f %u "$path") == 0 ]] || fail "Expected a root-owned directory at $path"
    mode=$(stat -f %Lp "$path")
    acl=$(ls -lde "$path")
    (( (8#$mode & 022) == 0 )) && [[ $acl != *" allow "* ]] || fail "Unsafe permissions or ACL on $path"
}
absent() { [[ ! -e $1 && ! -L $1 ]] || fail "Refusing existing path $1"; }

for dir in /usr /usr/local /usr/local/libexec /usr/local/var "$code" /Library /Library/LaunchDaemons; do
    trusted_dir "$dir"
done
[[ -f $receipt && ! -L $receipt && $(stat -f '%u:%Lp' "$receipt") == 0:600 ]] || fail "Missing or unsafe installation receipt"
{
    read -r host
    read -r role
    read -r number
    read -r user_guid
    read -r group_guid
} < "$receipt"
[[ -n $host && $role =~ ^[a-zA-Z_][a-zA-Z0-9_-]{0,30}$ && $number =~ ^4[0-9][0-9]$ ]] || fail "Invalid receipt"
if (( delete )); then
    [[ $2 == "$host" ]] || fail "Hostname does not match"
    validate_tree
    printf 'Permanently removing the owner signer, passkeys and database for %s\n' "$host"
fi
[[ -d $data && ! -L $data && $(stat -f %d "$data") == "$(stat -f %d /usr/local/var)" ]] || fail "Unexpected data path"

loaded() { launchctl print "system/$job" >/dev/null 2>&1; }
if [[ -f $code/retained ]]; then
    trusted_dir "$data"
    absent "$plist"
    absent "$code/signet"
    if loaded; then fail "Unexpected loaded daemon"; fi
else
    # Check both immutable identifiers before touching a possibly reused name.
    [[ $(dscl . -read "/Users/$role" GeneratedUID) == "GeneratedUID: $user_guid" &&
       $(dscl . -read "/Groups/$role" GeneratedUID) == "GeneratedUID: $group_guid" &&
       $(id -u "$role") == "$number" && $(id -g "$role") == "$number" &&
       $(dscl . -read "/Groups/$role" PrimaryGroupID) == "PrimaryGroupID: $number" &&
       $(stat -f %u "$data") == "$number" ]] || fail "Service identity changed"
    printf 'Stopping %s\n' "$job"
    if loaded; then launchctl bootout "system/$job"; fi
    for ((attempt=0; attempt<20; attempt++)); do
        if ! loaded; then
            if pgrep -u "$number" >/dev/null; then :
            elif [[ $? == 1 ]]; then break
            else fail "Cannot check service processes"
            fi
        fi
        sleep 1
    done
    (( attempt < 20 )) || fail "Service still active"
    printf 'Removing daemon, executable, log and %s account and group\n' "$role"
    # Seal the tree against later UID reuse before releasing the account.
    chown root:wheel "$data"
    chmod 0700 "$data"
    trusted_dir "$data"
    rm "$plist" "$code/signet" "$code/owner.log"
    dscl . -delete "/Users/$role"
    dscl . -delete "/Groups/$role"
    : > "$code/retained"
fi

if (( delete )); then
    delete_tree
    rm "$receipt" "$code/retained"
    rmdir "$code"
else
    printf 'Preserved %s behind a root-only directory and kept the installation receipt.\n' "$data"
fi
printf 'The login user still has the agent identity. Retire it separately before reinstalling.\n'
