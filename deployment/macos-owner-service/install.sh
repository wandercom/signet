#!/bin/bash -p
# macOS /bin/bash 3.2. Never trace bootstrap output.
set +x
set -euo pipefail
umask 077
ulimit -c 0
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
unset CDPATH bootstrap_json invitation

fail() { printf 'Installation failed: %s\n' "$*" >&2; exit 1; }
say() { printf '%s\n' "$*"; }
usage() {
    say "Usage: $0 --hostname HOST --display-name NAME --binary PATH [--agent-label LABEL] [--issuer NAME] [--agent-user USER] [--port N] [--service-user NAME] [--yes] [--dry-run]"
}

parse_args() {
    host='' display='' binary='' label='Local agent' issuer=local-agent agent=${SUDO_USER:-} port=4322 role=_signetowner dry=0 yes=0
    while (( $# )); do
        case "$1" in
            --yes) yes=1; shift; continue ;;
            --dry-run) dry=1; shift; continue ;;
            --help) usage; exit 0 ;;
            --hostname|--display-name|--binary|--agent-label|--issuer|--agent-user|--port|--service-user)
                { (( $# >= 2 )) && [[ -n $2 && $2 != --* && $2 != *[[:cntrl:]]* ]]; } || fail "Missing or invalid value for $1"
                case "$1" in
                    --hostname) host=$2 ;;
                    --display-name) display=$2 ;;
                    --binary) binary=$2 ;;
                    --agent-label) label=$2 ;;
                    --issuer)
                        # A leading hyphen would be read as an option by the signet command line.
                        [[ $2 =~ ^[a-z0-9][a-z0-9-]{0,63}$ ]] || fail "Expected --issuer to contain 1 to 64 lowercase ASCII letters, digits or hyphens, not starting with a hyphen"
                        issuer=$2 ;;
                    --agent-user) agent=$2 ;;
                    --port) port=$2 ;;
                    --service-user) role=$2 ;;
                esac ;;
            *) usage >&2; fail "Unknown argument" ;;
        esac
        shift 2
    done
    [[ -n $host && -n $display && -n $binary ]] || { usage >&2; exit 1; }
    if (( ! dry && EUID != 0 )); then fail "Run with sudo or use --dry-run"; fi
    if (( dry )) && [[ -z $agent ]]; then agent=$(id -un); fi
    dns_label='[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?'
    dns_pattern="^(${dns_label}[.])+${dns_label}\$"
    [[ $host =~ $dns_pattern && ${#host} -le 253 && ${host##*.} =~ [a-zA-Z] ]] || fail "Expected a DNS hostname without scheme or port"
    host=$(printf '%s' "$host" | tr '[:upper:]' '[:lower:]')
    { [[ $port =~ ^[1-9][0-9]{0,4}$ ]] && (( port <= 65535 )); } || fail "Invalid TCP port"
    for name in "$agent" "$role"; do
        [[ $name =~ ^[a-zA-Z_][a-zA-Z0-9_-]{0,30}$ ]] || fail "Invalid account name or missing --agent-user"
    done
    [[ $agent != "$role" && $role != root ]] || fail "Choose distinct agent and service accounts"
    for name in "$display" "$label"; do
        { [[ $name != -* ]] && valid_label "$name"; } || fail "Names must be valid UTF-8 of at most 60 bytes, not only whitespace, without control or bidirectional formatting characters, and not start with a hyphen"
    done
}

# Mirror signet's label rule (authority valid_label and text) byte for byte under LC_ALL=C.
valid_label() {
    local name=$1 rest
    (( ${#name} <= 60 )) || return 1
    printf '%s' "$name" | iconv -f UTF-8 -t UTF-8 >/dev/null 2>&1 || return 1
    # iconv also accepts code points above U+10FFFF, which are not UTF-8.
    [[ $name != *[$'\xf5'-$'\xff']* && $name != *$'\xf4'[$'\x90'-$'\xbf']* ]] || return 1
    # Control characters (C0, DEL, C1) and bidirectional embeddings, overrides and isolates.
    [[ $name != *[[:cntrl:]]* && $name != *$'\xc2'[$'\x80'-$'\x9f']* &&
       $name != *$'\xe2\x80'[$'\xaa'-$'\xae']* && $name != *$'\xe2\x81'[$'\xa6'-$'\xa9']* ]] || return 1
    # Not only Unicode White_Space, which Rust's trim removes.
    rest=${name//[[:space:]]/}
    rest=${rest//$'\xc2'[$'\x85\xa0']/}
    rest=${rest//$'\xe1\x9a\x80'/}
    rest=${rest//$'\xe2\x80'[$'\x80'-$'\x8a'$'\xa8\xa9\xaf']/}
    rest=${rest//$'\xe2\x81\x9f'/}
    rest=${rest//$'\xe3\x80\x80'/}
    [[ -n $rest ]]
}

paths() {
    code=$root/usr/local/libexec/signet-owner
    bin=$code/signet
    data=$root/usr/local/var/signet-owner
    service=$data/service
    job=tools.signet.owner
    plist=$root/Library/LaunchDaemons/$job.plist
    log=$root/private/var/log/$job.log
    url=http://127.0.0.1:$port
    agent_home="~$agent"
    # Seconds between public route checks while waiting for the Access login gate.
    route_retry=5
    # Limits for each public route check.
    route_timeout=10
    route_max_bytes=524288
}

now() { date +%s; }

trusted_dir() {
    local path=$1 mode acl
    [[ -d $path && ! -L $path && -O $path ]] || fail "Expected a root-owned directory at $path"
    mode=$(stat -f %Lp "$path")
    acl=$(ls -lde "$path")
    { (( (8#$mode & 022) == 0 )) && [[ $acl != *" allow "* ]]; } || fail "Unsafe permissions or ACL on $path"
}
absent() { [[ ! -e $1 && ! -L $1 ]] || fail "Refusing existing path $1"; }
as_user() {
    local account=$1
    shift
    /usr/bin/sudo -n -u "$account" -- /usr/bin/env -i PATH="$PATH" HOME=/var/empty "$@"
}

# An absolute login home other than /, without control characters, quotes or backslashes.
valid_home() {
    [[ $1 == /* && $1 != / && $1 != *[[:cntrl:]]* && $1 != *'"'* && $1 != *\\* ]]
}

terminal_check() {
    [[ $(uname -s) == Darwin && -t 1 && -w /dev/tty ]] || fail "Use a private macOS terminal"
    : > /dev/tty
}

preflight() {
    terminal_check
    [[ $binary == /* ]] || binary=$PWD/$binary
    [[ -f $binary && -x $binary && ! -L $binary ]] || fail "Supply a regular executable"
    cd /
    local parent
    for parent in "$root/usr" "$root/usr/local" "$root/Library" "$root/Library/LaunchDaemons" "$root/private" "$root/private/var" "$root/private/var/log"; do trusted_dir "$parent"; done
    for parent in "$root/usr/local/libexec" "$root/usr/local/var"; do
        if [[ -e $parent || -L $parent ]]; then trusted_dir "$parent"; fi
    done
    absent "$code"
    absent "$data"
    absent "$plist"
    absent "$log"
    if launchctl print "system/$job" >/dev/null 2>&1; then fail "Daemon already loaded"; fi
    if lsof -nP -iTCP:"$port" -sTCP:LISTEN >/dev/null; then fail "Port $port in use"; fi
    login_id=$(id -u "$agent") || fail "Unknown agent user"
    (( login_id >= 500 )) || fail "A login user is required"
    agent_home=$(dscl . -read "/Users/$agent" NFSHomeDirectory)
    agent_home=${agent_home#NFSHomeDirectory: }
    valid_home "$agent_home" || fail "Unsupported login home path"
    # shellcheck disable=SC2016 # Expanded in the login user shell.
    as_user "$agent" /bin/bash -p -c '
        [[ -d $1 && ! -L $1 && -O $1 && ! -L $1/.config &&
           ! -e $1/.config/signet-agent && ! -L $1/.config/signet-agent ]]
    ' check "$agent_home" || fail "Unsafe home or existing agent identity"
    if id "$role" >/dev/null 2>&1 || dscl . -read "/Groups/$role" >/dev/null 2>&1; then
        fail "Service account or group already exists"
    fi
}

on_exit() {
    local status=$1 path parent
    (( status != 0 )) || return 0
    set +e
    {
        for parent in $created_parents; do say "Created shared parent $parent"; done
        if (( created_code )); then say "Created $code"; fi
        if (( ! ready )); then
            # No account or service state exists before a complete receipt.
            if (( created_code )); then
                if [[ -f $code/installation ]]; then rm "$code/installation"; fi
                rmdir "$code"
            fi
            for parent in $created_parents; do rmdir "$parent"; done
            say "Rolled back pre-receipt setup."
            return "$status"
        fi
        for path in "/Groups/$role" "/Users/$role"; do
            if dscl . -read "$path" GeneratedUID >/dev/null 2>&1; then say "Created $path"; fi
        done
        if (( created_config )) && [[ -d $agent_home/.config ]]; then say "Created shared parent $agent_home/.config"; fi
        for path in "$code/installation" "$bin" "$data" "$service" "$service"/* "$code/agent" "$identity" \
                    "$identity/trust.json" "$identity/agent.seed" "$log" "$plist"; do
            if [[ -e $path ]]; then say "Created $path"; fi
        done
        if launchctl print "system/$job" >/dev/null 2>&1; then say "Loaded $job"; fi
        say "To discard this partial installation including its new signer and database, run"
        printf 'sudo %q --delete-data %q\n' "$uninstaller" "$host"
    } >&2
    return "$status"
}

create_account() {
    local users groups primary candidate guid group_guid parent
    users=$(dscl /Search -list /Users UniqueID)
    groups=$(dscl /Search -list /Groups PrimaryGroupID)
    primary=$(dscl /Search -list /Users PrimaryGroupID)
    [[ -n $users && -n $groups && -n $primary ]] || fail "Cannot enumerate directory IDs"
    # Exclude UIDs, GIDs and users' primary groups, even without a group record.
    candidate=$(printf '%s\n' "$users" "$groups" "$primary" | awk -v role="$role" '
        tolower($1)==tolower(role) { collision=1 }
        { used[$NF]=1 }
        END { if (!collision) for (i=499; i>=400; i--) if (!(i in used)) {print i; break} }')
    [[ $candidate =~ ^4[0-9][0-9]$ ]] || fail "Name collision or no free UID/GID in 400..499"
    guid=$(uuidgen)
    group_guid=$(uuidgen)
    created_config=0
    created_code=0
    ready=0
    created_parents=''
    trap 'on_exit "$?"' EXIT
    for parent in "$root/usr/local/libexec" "$root/usr/local/var"; do
        if [[ ! -d $parent ]]; then
            mkdir -m 0755 "$parent"
            created_parents="$created_parents $parent"
        fi
        trusted_dir "$parent"
    done
    # Exclusive creation also serializes competing installations.
    mkdir -m 0755 "$code"
    created_code=1
    chown root:wheel "$code"
    trusted_dir "$code"
    printf '%s\n' "$host" "$role" "$candidate" "$guid" "$group_guid" > "$code/installation"
    ready=1
    printf 'version 2\n' >> "$code/installation"
    say "Creating $role with UID and GID $candidate using dscl"
    dscl . -create "/Groups/$role" GeneratedUID "$group_guid"
    dscl . -create "/Groups/$role" PrimaryGroupID "$candidate"
    dscl . -create "/Groups/$role" Password '*'
    dscl . -create "/Users/$role" GeneratedUID "$guid"
    dscl . -create "/Users/$role" IsHidden 1
    dscl . -create "/Users/$role" UserShell /usr/bin/false
    dscl . -create "/Users/$role" NFSHomeDirectory /var/empty
    dscl . -create "/Users/$role" Password '*'
    dscl . -create "/Users/$role" PrimaryGroupID "$candidate"
    dscl . -create "/Users/$role" UniqueID "$candidate"
    [[ $(id -u "$role") == "$candidate" && $(id -g "$role") == "$candidate" ]] || fail "Unexpected service identity"
}

bootstrap() {
    local reason
    if ! bootstrap_json=$(as_user "$role" "$bin" owner-bootstrap --dir "$service" --rp-id "$host" \
        --origin "https://$host" --display-name "$display" --agent-label "$label"); then
        # A failure carries no invitation; still read only its error member.
        reason=$(printf '%s' "$bootstrap_json" | plutil -extract error raw -o - - 2>/dev/null) || reason=''
        unset bootstrap_json
        if [[ -n $reason && $reason != *[[:cntrl:]]* ]]; then fail "Bootstrap failed: $reason"; fi
        fail "Bootstrap failed"
    fi
    invitation=$(printf '%s' "$bootstrap_json" | plutil -extract invitation raw -o - - 2>/dev/null)
    expires=$(printf '%s' "$bootstrap_json" | plutil -extract expires_at raw -o - - 2>/dev/null)
    unset bootstrap_json
    [[ $invitation =~ ^[a-f0-9]{64}$ && $expires =~ ^[0-9]+$ ]] || fail "Invalid bootstrap response"
    expiry_local=$(date -r "$expires" '+%Y-%m-%d %H:%M:%S %Z')
}

handoff() {
    # All writes under the login home run as the login user, including creation.
    if [[ ! -d $agent_home/.config ]]; then created_config=1; fi
    # shellcheck disable=SC2016
    agent_inode=$(as_user "$agent" /bin/bash -peu -c '
        umask 077
        if [[ ! -d $1/.config ]]; then mkdir -m 0700 "$1/.config"; fi
        [[ ! -L $1/.config && -O $1/.config ]]
        mkdir -m 0700 "$1/.config/signet-agent"
        stat -f %d:%i "$1/.config/signet-agent"
    ' prepare "$agent_home")
    printf '%s\n' "$agent" "$login_id" "$agent_home" "$agent_inode" > "$code/agent"
    as_user "$agent" /bin/chmod -N "$identity"
    local file
    for file in trust.json agent.seed; do
        # shellcheck disable=SC2016
        as_user "$role" /bin/cat "$service/$file" |
            as_user "$agent" /bin/bash -peu -c '
                umask 077
                set -C
                cd "$1"
                [[ -O . && $(stat -f %Lp .) == 700 ]]
                cat > "$2"
                chmod -N "$2"
                [[ -f $2 && ! -L $2 && -O $2 && $(stat -f %Lp "$2") == 600 ]]
                if [[ $2 == agent.seed ]]; then [[ $(stat -f %z "$2") == 32 ]]; fi
            ' receive "$identity" "$file"
    done
    as_user "$role" /bin/rm "$service/agent.seed"
}

write_plist() {
    cat <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$job</string>
  <key>UserName</key><string>$role</string>
  <key>GroupName</key><string>$role</string>
  <key>ProgramArguments</key><array>
    <string>$bin</string><string>owner-serve</string>
    <string>--database</string><string>$service/authority.sqlite</string>
    <string>--trust-config</string><string>$service/trust.json</string>
    <string>--owner-config</string><string>$service/owner.json</string>
    <string>--owner-key-file</string><string>$service/owner.seed</string>
    <string>--port</string><string>$port</string>
  </array>
  <key>KeepAlive</key><true/>
  <key>Umask</key><integer>63</integer>
  <key>StandardOutPath</key><string>$log</string>
  <key>StandardErrorPath</key><string>$log</string>
</dict></plist>
PLIST
}

record_path() {
    local inode
    inode=$(stat -f %d:%i "$2")
    printf '%s %s\n' "$1" "$inode" >> "$code/installation"
}

start_daemon() {
    install -o "$role" -g "$role" -m 0600 /dev/null "$log"
    record_path log "$log"
    (set -C; : > "$plist")
    record_path plist "$plist"
    write_plist > "$plist"
    chown root:wheel "$plist"
    chmod 0644 "$plist"
    plutil -lint -s "$plist"
    launchctl bootstrap system "$plist"
    local attempt
    for ((attempt=0; attempt<30; attempt++)); do
        if curl -q --noproxy '*' --fail --silent --max-time 1 --output /dev/null \
            --header "Host: $host" "$url/"; then return; fi
        sleep 1
    done
    fail "No healthy listener on $url. Check $log"
}

verify_isolation() {
    # Positive controls ensure missing files or failed user switches cannot pass.
    # shellcheck disable=SC2016
    as_user "$role" /bin/bash -p -c '
        [[ -r $1/owner.seed && -r $1/authority.sqlite && -x $1 ]]
    ' check "$service" || fail "Service files unavailable"
    # shellcheck disable=SC2016
    as_user "$agent" /bin/bash -p -c '
        [[ -r $1 && -x $1 ]] || exit 1
        for path in "$2/owner.seed" "$2/authority.sqlite" "$3"; do
            if (exec 3< "$path") 2>/dev/null; then exit 1; fi
        done
        [[ ! -x $3 ]]
    ' verify "$bin" "$service" "$data" || fail "Agent access checks failed"
    say "PASS: agent cannot open the owner seed, database or data directory"
    local pid listeners
    pid=$(launchctl print "system/$job" | awk '!seen && $1=="pid" && $2=="=" {print $3; seen=1}')
    [[ $pid =~ ^[1-9][0-9]*$ ]] || fail "No daemon PID"
    listeners=$(lsof -nP -iTCP:"$port" -sTCP:LISTEN -Fpn | grep '^[pn]') || fail "Cannot inspect listener"
    [[ $listeners == "$(printf 'p%s\nn127.0.0.1:%s' "$pid" "$port")" ]] || fail "Expected only the launchd service on 127.0.0.1:$port"
    say "PASS: only the launchd service listens on 127.0.0.1:$port"
}

confirm_host() {
    local answer
    printf 'Type %s to continue: ' "$host" >&2
    { IFS= read -r answer && [[ $answer == "$host" ]]; } || fail "Hostname not confirmed"
}

check_route() {
    # curl resolves the public name itself (exit 6 means DNS failure).
    # Disable curlrc, proxies and redirects. Never print remote content or URLs.
    # Fail safe: only a confirmed Access login gate releases the invitation.
    # Check the owner page and an enrollment endpoint, because an Access policy
    # can cover one path of a hostname and not another. Ask each the way the
    # page does: read the page, and send enrollment a POST. That POST is empty,
    # so it holds no invitation and the service refuses it before enrollment.
    local page reason remaining pause
    while :; do
        reason=
        for page in "" api/enroll/begin; do
            remaining=$(( expires - $(now) ))
            if (( remaining <= 0 )); then
                fail "The invitation expired at $expiry_local before Cloudflare Access was confirmed for https://$host/. It was never shown. Fix the Tunnel and Access, remove this installation with the command below and install again."
            fi
            # Neither a request nor a pause may outlast the invitation.
            check_page "https://$host/$page" "$(( remaining < route_timeout ? remaining : route_timeout ))"
            [[ -z $reason ]] || break
        done
        if [[ -z $reason ]]; then
            say "Cloudflare Access stopped the requests for the owner page and enrollment at its login redirect (expected). Sign in on the phone to check the origin."
            return
        fi
        remaining=$(( expires - $(now) ))
        pause=$route_retry
        if (( remaining > pause )); then
            say "Waiting for the Cloudflare Access login gate: $reason The invitation is withheld until Access is confirmed. Checking again in $pause seconds. The invitation expires at $expiry_local."
        else
            # Too little time is left for another check.
            pause=$(( remaining > 0 ? remaining : 0 ))
            say "Waiting for the Cloudflare Access login gate: $reason The invitation is withheld and expires at $expiry_local, before the next check."
        fi
        sleep "$pause"
    done
}

# Set reason (check_route's) when the page at $1 is not confirmed to be behind Access.
check_page() {
    local page=$1 limit=$2 method=() response info status location result=0
    local login='^https://[a-zA-Z0-9.-]+[.]cloudflareaccess[.]com/cdn-cgi/access/login/'
    [[ $page == "https://$host/" ]] || method=(--data '')
    response=$(curl -q --noproxy '*' --silent --max-time "$limit" --max-filesize "$route_max_bytes" \
        ${method[@]+"${method[@]}"} --max-redirs 0 --write-out '\n%{http_code}|%{redirect_url}' "$page") || result=$?
    if (( result == 0 )); then
        info=${response##*$'\n'}
        status=${info%%|*}
        location=${info#*|}
        if [[ $status == 200 && $response == *'<title>Your Signet '* &&
              $response == *'<body data-preview="false">'* ]]; then
            # Never reveal the invitation while anyone can reach the enrollment page.
            fail "Anonymous request reached the Signet owner page at $page. The invitation is withheld. Disable the route, require Cloudflare Access for $host, discard this installation and install again."
        fi
        if [[ $status == 30[12378] && ( $location =~ $login || $location == "https://$host/cdn-cgi/access/login/"* ) ]]; then
            return
        fi
        reason="$page returned HTTP $status instead of the Cloudflare Access login redirect."
        if [[ $status == 401 ]]; then
            reason="$reason If Managed OAuth is on, Access answers this way: turn it off in the Access application for $host."
        elif [[ $page != "https://$host/" ]]; then
            # The owner page is gated, so this address probably has no gate of its own.
            reason="$reason Access may not cover enrollment. Require it for the whole hostname."
        fi
        return
    fi
    case $result in
        6) reason="DNS for $host does not resolve yet." ;;
        7) reason="Could not connect to $page yet." ;;
        28) reason="$page did not answer within $limit seconds." ;;
        63) reason="$page sent an answer larger than $route_max_bytes bytes." ;;
        35|51|53|54|58|59|60|64|66|77|80|82|83|90|91) reason="Could not establish a trusted TLS connection to $page yet (curl exit $result)." ;;
        *) reason="The check of $page failed with curl exit $result." ;;
    esac
}

show_invitation() {
    printf 'Private enrollment invitation (expires %s): %s\n' "$expiry_local" "$invitation" > /dev/tty
}

install_steps() {
    say "The Cloudflare Tunnel to $url (Host $host) and Cloudflare Access policy for $host must already exist."
    say "The invitation lasts 15 minutes from bootstrap, including any wait for the public route. The printed expiry is the exact deadline."
    if (( dry )); then
        say "DRY RUN: plan only, no changes or credentials generated"
    else
        say "Checking macOS, private terminal, trusted paths, accounts, existing installation and port"
        preflight
        if (( ! yes )); then confirm_host < /dev/tty; fi
    fi
    identity=$agent_home/.config/signet-agent
    say "a. Create hidden account and group $role with dscl, free UID/GID 400..499, /usr/bin/false, /var/empty"
    if (( ! dry )); then create_account; fi
    say "b. Install $binary at $bin in $code (root:wheel 0755 for both) and print SHA-256"
    if (( ! dry )); then
        install -o root -g wheel -m 0755 "$binary" "$bin"
        record_path binary "$bin"
        /usr/bin/openssl dgst -sha256 "$bin"
    fi
    say "c. Create $data ($role:$role 0700)"
    if (( ! dry )); then
        mkdir -m 0700 "$data"
        record_path data "$data"
        chown "$role:$role" "$data"
    fi
    say "d. As $role run $bin owner-bootstrap --dir $service --rp-id $host --origin https://$host --display-name $display --agent-label $label"
    if (( ! dry )); then bootstrap; fi
    say "e. Create $identity ($agent 0700), move agent.seed and copy trust.json ($agent 0600 each)"
    if (( ! dry )); then handoff; fi
    say "Anything running as $agent can PROPOSE with this key and nothing more. Approval requires the owner."
    say "f. Install $plist (root:wheel 0644), KeepAlive as $role, log $log ($role 0600), launchctl bootstrap system $plist and wait for $url"
    if (( dry )); then write_plist; else start_daemon; fi
    say "g. Verify $agent cannot open $service/owner.seed, $service/authority.sqlite or $data and only the daemon listens on 127.0.0.1:$port"
    if (( ! dry )); then verify_isolation; fi
    say "h. Resolve $host and check https://$host/ and its enrollment endpoint without following redirects. Recheck every $route_retry seconds until the Cloudflare Access login gate is confirmed, and withhold the invitation until then. Stop if the owner page is open or the invitation expires"
    if (( ! dry )); then check_route; fi
    say "1. Open https://$host/ on your phone and enroll before the invitation expires."
    say "2. Add a backup passkey now. Losing the only passkey locks you out permanently."
    say "3. Add this signet block to the configuration of the agent that will request approvals."
    say "   Its trust_config is the agent's own writable copy, for proposing and polling only. The issuer that performs approved effects must verify each approval against its own pinned copy of $service/trust.json in a location $agent cannot modify (see README)."
    printf '  "signet": {\n    "bin": "%s",\n    "endpoint": "%s/api/agent",\n    "host": "%s",\n    "trust_config": "%s/trust.json",\n    "agent_key_file": "%s/agent.seed",\n    "issuer": "%s",\n    "inbox_url": "https://%s/"\n  }\n' \
        "$bin" "$url" "$host" "$identity" "$identity" "$issuer" "$host"
    if (( ! dry )); then
        (( expires > $(now) )) || fail "Enrollment invitation already expired"
        show_invitation
        unset invitation
    fi
}

if [[ ${BASH_SOURCE[0]} != "$0" ]]; then
    (( EUID != 0 )) || exit 1
    return
fi
readonly root=''
uninstaller=$(cd "$(dirname "$0")" && pwd -P)/uninstall.sh
parse_args "$@"
paths
install_steps
