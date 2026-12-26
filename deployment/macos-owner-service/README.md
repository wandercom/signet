# Run Signet owner approvals on a Mac

The Mac hosts the inbox. The phone authorizes decisions with a passkey. The
installer sets up the local service only. You manage Cloudflare, enroll the
phone, and add the printed configuration to Nessus.

## Before you start

Choose a stable public hostname you control, such as `approve.example.com`.
Signet pins the hostname and HTTPS origin for passkeys. Prepare Cloudflare
Access and the Tunnel connector in advance. **The invitation lasts 15 minutes
from bootstrap** and appears once at the end, with a local expiry time.

Use a trusted Mac and a private, unrecorded terminal. Keep agents stopped
during setup. Verify the scripts and release binary from a trusted source
and protect them against replacement before using sudo. Avoid terminal
sharing, session capture and sudo I/O recording. Anyone who sees the unused
invitation could attempt first enrollment. Never paste it into chat or logs.

From the repository root, build the binary if needed and preview the plan.

```sh
cargo build --locked --release -p signet
deployment/macos-owner-service/install.sh --dry-run \
  --hostname approve.example.com --display-name "My approvals" \
  --binary "$PWD/target/release/signet"
```

The preview generates no credentials and skips live machine checks. On a
recent macOS with `plutil -extract ... raw`, run the following as the owner.

```sh
sudo deployment/macos-owner-service/install.sh \
  --hostname approve.example.com --display-name "My approvals" \
  --binary "$PWD/target/release/signet"
```

Defaults are `--agent-user` from `SUDO_USER`, `--agent-label nessus`,
`--service-user _signetowner` and `--port 4322`. Use the same hostname and
port throughout. Compare the printed SHA-256 with your trusted build.

## What changes

* The installer uses `dscl` to create a hidden local user and group with a
  free ID from 400 through 499, a disabled password, shell `/usr/bin/false`
  and home `/var/empty`. It installs the executable under
  `/usr/local/libexec/signet-owner` as root:wheel, mode 0755.
* The service account bootstraps the signer, trust configuration and SQLite
  database under `/usr/local/var/signet-owner/service`. The parent is private
  to that account (0700). The login user receives the agent seed and a copy
  of public trust data in `~/.config/signet-agent` (0700, files 0600).
  The service removes its copy of the agent seed.
* The system job `/Library/LaunchDaemons/tools.signet.owner.plist` keeps
  Signet running under the service identity. The installer checks the HTTP
  response, matches the loopback listener to the job PID and attempts to
  open the owner seed, database and data directory as the login user.
  Require both PASS lines before publishing the route.

Every process running as the login user can propose actions and check
their status. The agent key grants no approval authority. This separation
protects the owner files from ordinary same-user agents. It assumes trusted
administrators and a trusted enrollment session. It cannot protect against
root, physical access, a compromised paired browser, or an agent with sudo
access. Treat local agent configuration and requests as untrusted and
review each action on the phone.

Existing accounts, installation paths, agent identities and unsafe parent
permissions cause refusal. Keep root-owned parents protected even if a
package manager normally manages them. A failure can leave partial state.
Keep the route closed, inspect the last announced step and have an
administrator review that state before retrying. There is no automatic
rollback or invitation reprint.

## Publish and enroll

1. In Cloudflare Zero Trust, create a [self-hosted Access application](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/self-hosted-public-app/)
   covering the entire hostname. Allow only your identity and require MFA.
   Remove any bypass rules. Run the Tunnel connector on the Mac and publish
   that hostname to `http://127.0.0.1:4322`. Preserve the public Host header.
   If an override is needed, set [HTTP Host Header](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/configure-tunnels/origin-parameters/)
   to `approve.example.com`. Signet rejects other hosts. Provide no other
   route to this port, including LAN proxies or router forwarding. Exclude
   the hostname from caching and request-body logging. Check in a signed-out
   browser that Access gates the page before Signet appears.
2. On the phone, open `https://approve.example.com/`, authenticate through
   Access and enter the invitation directly before expiry. Enroll a passkey.
3. **Add a backup passkey immediately** on an independent device or security
   key. Losing the only passkey permanently locks you out of this authority.
   There is no recovery procedure.
4. Copy the printed `signet` block into the Nessus owner configuration.
   Use the real install output for absolute paths. Nessus calls the local
   `/api/agent` endpoint with the public Host header and issuer `nessus`.
   The inbox URL opens the public HTTPS page.

## Check operation

Look for a running job, a single loopback listener and startup messages.
The service log is mode 0600. Keep its contents private.

```sh
sudo launchctl print system/tools.signet.owner
sudo lsof -nP -iTCP:4322 -sTCP:LISTEN
sudo tail -n 30 /usr/local/libexec/signet-owner/owner.log
```

As the login user, send a status query for a made-up proposal.

```sh
fake=$(printf '%064d' 0)
/usr/local/libexec/signet-owner/signet agent-approval-status \
  --endpoint http://127.0.0.1:4322/api/agent --host approve.example.com \
  --trust-config "$HOME/.config/signet-agent/trust.json" \
  --agent-key-file "$HOME/.config/signet-agent/agent.seed" \
  --issuer nessus --proposal-id "$fake" --request-digest "$fake"
```

Expect a nonzero exit with `agent request rejected by service` for the
unknown ID. A rejection alone cannot prove correct configuration. Check the
pinned host and log if real proposals fail.

## Uninstall and rotate

Close the Tunnel route first. Run `sudo deployment/macos-owner-service/uninstall.sh`
to stop the job and remove its plist, executable, log, user and group.
The data stays behind a root-only directory. Keep the root-owned installation
receipt for later removal. The login user's agent directory stays in place.

**Permanent deletion destroys the owner signer, enrolled credential records
and database.** Only if you intend to abandon this authority, run
`sudo deployment/macos-owner-service/uninstall.sh --delete-data approve.example.com`
with the exact lowercase hostname. This also works after a preserving
uninstall. Unexpected directory contents halt deletion for manual review.

To rotate, retire the old authority and remove its data as above. As the
login user, move the old agent directory to protected storage or retire it
securely. Perform a fresh installation, enroll both passkeys again, replace
the Nessus configuration and verify the new identity. The same fresh start
is required if the invitation expires before first enrollment.

## Local tests

Run `python3 -B deployment/macos-owner-service/test_installer.py -v` from
the repository root. It exercises the preview, parses the plist and config,
checks both scripts' syntax and runs ShellCheck when available. It never
loads a job or runs the uninstaller.
