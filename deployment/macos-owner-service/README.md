# Run Signet owner approvals on a Mac

The Mac hosts the inbox. The phone authorizes decisions with a passkey. The
installer sets up the local service only. You manage Cloudflare, enroll the
phone, and add the printed configuration to the requesting agent.

## 1. Configure Cloudflare first

Choose a stable public hostname you control, such as `approve.example.com`.
Signet pins the hostname and HTTPS origin for passkeys. Prepare Cloudflare
Access and the Tunnel connector in advance. **The invitation lasts 15 minutes
from bootstrap** and appears once at the end, with a local expiry time.

In Cloudflare Zero Trust, create a [self-hosted Access application](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/self-hosted-public-app/)
covering the entire hostname. Allow only your identity and require MFA.
Remove any bypass rules. Run the Tunnel connector on the Mac and publish
that hostname to `http://127.0.0.1:4322`. Preserve the public Host header.
If an override is needed, set [HTTP Host Header](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/configure-tunnels/origin-parameters/)
to `approve.example.com`. Signet rejects other hosts. Provide no other
route to this port, including LAN proxies or router forwarding. Exclude
the hostname from caching and request-body logging. Check in a signed-out
browser that Access gates the page before Signet appears.
Leave [Managed OAuth](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/managed-oauth/)
off for this application. The installer releases the invitation only when
Access answers with its browser-login redirect. With Managed OAuth on, Access
answers command-line requests such as the installer's with HTTP 401 instead.
The Tunnel origin will show as down until the daemon starts. Check that
Access requires a login before installing. Protect the connector and keep
the Mac awake during enrollment.

## 2. Install on the Mac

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

The installer defaults to `--agent-label "Local agent"` and `--issuer local-agent`.
Use `--issuer NAME` to change the issuer in the printed settings. Choose 1–64
lowercase ASCII letters, digits or hyphens, not starting with a hyphen. The other defaults are
`--agent-user` from `SUDO_USER`,
`--service-user _signetowner` and `--port 4322`. Use the same hostname and
port throughout. Compare the printed SHA-256 with your trusted build.

Type the public hostname when prompted. Use `--yes` only if you have already
checked Access and the Tunnel. The dry run skips the prompt automatically.
After the local checks the installer requests the public HTTPS page and sends
an empty POST to an enrollment endpoint, without the invitation, credentials
or redirects. An Access login redirect is expected from both. This is a smoke
check of those two addresses, not proof that the Access policy covers every
path or admits only you. Require Access for
the whole hostname and check its policy yourself. Phone sign-in tests the
origin. If the owner page appears
directly, anyone can reach enrollment. The installer then stops with an
error and withholds the invitation and enrollment steps, even if the page
appears only after earlier checks failed. Disable the route, require Access
for the hostname, run the printed cleanup command and install again.

Any other result is inconclusive: DNS that does not resolve yet, a failed
connection, or another HTTP status. A 401 usually means that Managed OAuth is
on: turn it off, as described in step 1. If only the enrollment endpoint gives
another status (415 when the request reaches Signet), Access probably does not cover it: require Access for the whole
hostname. The installer then keeps running and
withholds the invitation. Every 5 seconds it prints what it is waiting for
and checks again. It shows the invitation only after it sees both Access
login redirects. No check or pause runs past the invitation's expiry. If the
invitation expires first, the installer stops without showing it and prints the
cleanup command. Fix the Tunnel and Access, run that command and install again.
The clock starts at bootstrap, so use the printed local time even if startup
was slow.

## 3. Enroll on the phone and add a backup

1. On the phone, open `https://approve.example.com/`, authenticate through
   Access and enter the invitation directly before expiry. Enroll a passkey.
2. **Add a backup passkey immediately** on an independent device or security
   key. Losing the only passkey permanently locks you out of this authority.
   There is no recovery procedure.
3. Copy the printed `signet` block into the requesting agent's configuration.
   Use the real install output for absolute paths. The agent calls the local
   `/api/agent` endpoint with the public Host header and the configured issuer.
   The inbox URL opens the public HTTPS page.
4. Provision a separate verification pin for the issuer that performs
   approved effects, as described in [Pin trust for the executing issuer](#pin-trust-for-the-executing-issuer).

If every passkey is lost, the page still says **Welcome back** and offers
**Continue with passkey**. Your device cannot supply an enrolled credential.
You may see “The passkey check was cancelled or unavailable. Nothing was
approved.” Even an open session needs a passkey for approvals. There is no
email reset or agent override. The only way forward is a new authority.
Reconcile outstanding actions, retire the old authority and follow the
rotation procedure below.

## Pin trust for the executing issuer

The printed `trust_config` is the agent's own copy in
`~/.config/signet-agent`. The login user owns it, so any agent process can
replace it, and the `verified` field from agent status proves nothing to
anyone else. Use it only for proposing and polling.

The system that acts on an approval must check it with trust data the agent
cannot change.

1. Run the issuer under an account other than the login user, or as a root
   service. Anything running as the login user can modify that user's files
   and processes.
2. As an administrator, copy the service's trust configuration into a
   directory the login user cannot write, owned by root or the issuer's
   account. For example, with your own destination path:

   ```sh
   sudo install -d -o root -g wheel -m 0755 /path/to/issuer/pins
   sudo install -o root -g wheel -m 0644 \
     /usr/local/var/signet-owner/service/trust.json /path/to/issuer/pins/trust.json
   ```

   Every parent directory must also be unwritable by the login user. Never
   copy from `~/.config/signet-agent`.
3. Compare its SHA-256 with the service copy, using `shasum -a 256` on both
   files as root. Record the digest with the issuer's configuration.
4. Verify every approval with that pin before any effect. The issuer computes
   the request digest itself, from the exact request it is about to execute.
   Never take the digest, issuer name or trust data from the agent. For
   example, with the approval object saved to `approval.json`:

   ```sh
   signet external-verify --trust-config /path/to/issuer/pins/trust.json \
     --approval @approval.json --issuer local-agent \
     --request-digest "$ISSUER_COMPUTED_REQUEST_DIGEST"
   ```

   Pin the expected issuer name in the issuer's own protected configuration,
   next to the trust file. Take it from the `--issuer` value you installed
   with, or from the default `local-agent`, never from the agent or its copy of
   the `signet` block. The digest is 64 lowercase hexadecimal characters. Add `--client-key` if more than
   one agent key is registered. Equivalently, pin the owner public key, authority ID and agent client key
   from that file in the issuer's own protected configuration. Then enforce
   one-time use as described in the
   [authority service guide](../../docs/authority-service.md).

Repeat this after every reinstallation or rotation. A new authority has new
keys, and approvals from the old one must stop verifying.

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
  Require both PASS lines before enrolling.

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
Disable the route and review the installer’s list of created items.
Before a receipt exists it rolls back its empty directories. Afterward it
prints one cleanup command with the hostname. That command destroys the
new signer and database. Use it only to discard the failed installation.
Missing components are skipped. A changed identity or unexpected file needs
manual review. Restore the protected route before starting over. There is no
invitation reprint.

## Check operation

Look for a running job, a single loopback listener and startup messages.
The service log is mode 0600. Keep its contents private.

```sh
sudo launchctl print system/tools.signet.owner
sudo lsof -nP -iTCP:4322 -sTCP:LISTEN
sudo tail -n 30 /private/var/log/tools.signet.owner.log
```

As the login user, send a status query for a made-up proposal.

```sh
fake=$(printf '%064d' 0)
/usr/local/libexec/signet-owner/signet agent-approval-status \
  --endpoint http://127.0.0.1:4322/api/agent --host approve.example.com \
  --trust-config "$HOME/.config/signet-agent/trust.json" \
  --agent-key-file "$HOME/.config/signet-agent/agent.seed" \
  --issuer local-agent --proposal-id "$fake" --request-digest "$fake"
```

Expect a nonzero exit with `agent request rejected by service` for the
unknown ID. A rejection alone cannot prove correct configuration. Check the
pinned host and log if real proposals fail.

## Uninstall and rotate

Close the Tunnel route first. Run `sudo deployment/macos-owner-service/uninstall.sh`
to stop the job and remove its plist, executable, log, user and group.
The data stays behind a root-only directory. Keep the root-owned installation
receipt for later removal. Cleanup removes the recorded agent files and
directory as the login user after checking the login identity, directory
device and inode, and allowed filenames. Shared parent directories remain.

**Permanent deletion destroys the owner signer, enrolled credential records
and database.** Only if you intend to abandon this authority, run
`sudo deployment/macos-owner-service/uninstall.sh --delete-data approve.example.com`
with the exact lowercase hostname. This also works after a preserving
uninstall. Unexpected directory contents halt deletion for manual review.

To rotate, retire the old authority and remove its data as above. Reestablish
the Access policy and Tunnel first. Perform a fresh installation, enroll both
passkeys again, replace the agent’s `signet` block and verify the new identity.
The same fresh start is required if the invitation expires before first enrollment.

## Local tests

From the repository root, as a regular user, run every installer test.

```sh
python3 -B -m unittest discover -s deployment/macos-owner-service -p 'test_*.py' -v
```

The tests parse the preview, plist and agent configuration, check the
issuer and label options and check Bash syntax. A temporary tree exercises
installation failures and cleanup with simulated account, launchd, network
and privilege operations. Those lifecycle fixtures need macOS because they
use BSD `stat -f` and `ls -e`. The tests call the deletion functions on
fixture files only. ShellCheck runs when available.
