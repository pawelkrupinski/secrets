# Handoff: service secrets + hardening the vault against same-user and root access

Status as of 2026-10-15, repo at `1f15ac1`. **Nothing in `Sources/` has been changed yet** — this
is design + verified probes only. Probe sources are in `docs/handoff/probes/`.

## Goal (from the user)

Add a HashiCorp-Vault-like way to pass secrets to **local services on this Mac** (not remote
servers — explicitly "local only"), such that:

1. only a specific service can read a specific subset of secrets,
2. secrets can't be stolen in transit (or at rest),
3. ideally no Touch ID is needed when a service fetches its secrets.

The user said it's fine to move storage out of the Keychain as long as values stay encrypted
and unstealable. They asked whether this should be a separate service; the recommendation (not
yet explicitly confirmed by the user) is to **extend this vault**: one daemon, one store, separate
sockets for interactive users and services.

## Current state of the vault (what you're building on)

- `secretsd` runs as a **LaunchAgent as the user** (`LaunchAgents/dev.pawel.secretsd.plist`),
  socket `~/Library/Application Support/secrets/secrets.sock` (+ `ssh-agent.sock`), paths in
  `Sources/secrets/main.swift:3-9`.
- Values live in the login Keychain, one item per key (`KeychainStore.swift`), each **sealed**
  by `VaultSeal.swift`: ECDH with a Secure Enclave P-256 key-agreement key → HKDF → AES-GCM,
  AAD = service + NUL + account. The SE key blob is itself a Keychain item (`__vault` /
  `SE_KEY_AGREEMENT`), `WhenUnlockedThisDeviceOnly`, created **without** any access-control flags.
- Access gate is software in the daemon: per (session anchor, namespace) Touch ID unlock.
  Anchor = Claude Code process (or parent shell) found by walking the caller's ancestry
  (`ProcessAncestry.swift`, uses `proc_pidinfo(PROC_PIDTBSDINFO)` and `pbi_start_tvsec`).
  See `Daemon.swift:67` (`handle`) and `Daemon.swift:253` (`liveNamespaces`).
- `secrets run NAMESPACE [ENV[=KEY]...] -- cmd` (`RunCommand.swift`) execs a command with
  values in env vars.
- README's "Same-user trust boundary" caveat predates `VaultSeal` and is partly stale.

## Findings

### Threat model of the current vault
- **Any same-user process** can read the `__vault` blob from the login keychain, load it with
  CryptoKit (the ad-hoc daemon reloads it across rebuilds, so it's not code-identity-bound),
  ask the SE to do ECDH, and decrypt every value — **no Touch ID**. It can also kill/replace the
  daemon. So per-service isolation under one uid only binds well-behaved callers.
- **Root / anyone with the admin password** (on this Mac that's the user's login password):
  while the user is logged in, can run as the user and do the above — Touch ID is not needed.
  Logged out / after reboot the login keychain is locked by the login password, so a root
  password that differs from the user's isn't enough alone.
- Off-machine copies (disk, backup, exported keychain) are useless — SE binds to this Mac.
- Moving storage out of the Keychain changes nothing by itself: the issue is **who can use the
  key**, not where ciphertext lives.

### Verified by probe (run as a system LaunchDaemon with `UserName=nobody`, no login session)
| Check | Result |
|---|---|
| `SecureEnclave.isAvailable`, create KeyAgreement key, reload from `dataRepresentation`, ECDH | works |
| SE Signing key create/sign/verify | works |
| `proc_pidpath` on the user's processes | works |
| `proc_pidinfo(PROC_PIDTBSDINFO)` on another uid's processes | **EPERM** (fails even same-user → root procs) |
| `sysctl {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid}` → uid, `e_ppid`, `p_starttime` | works cross-uid |

Implication: a daemon running as a dedicated uid can still do session pinning if
`ProcessAncestry` switches from `proc_pidinfo` to `sysctl KERN_PROC_PID` (bonus: `p_starttime`
has µs resolution → tighter anchor than today's whole seconds).

Re-run: `sudo docs/handoff/probes/run-as-daemon.sh $$` from a real Terminal (sudo needs a TTY;
the Claude `!` prefix can't do it). Build first: `swiftc -O probe.swift -o seprobe` in that dir.

### Not yet verified
- **SE key with `.biometryCurrentSet` access control from an ad-hoc-signed binary** (no
  entitlements): does ECDH/sign prompt Touch ID and refuse without it? Expected yes (CryptoKit
  SE keys don't need keychain entitlements), but Phases 3 and the master-key design depend on
  it. Probe it first; it will need one human Touch ID.

## Proposed design ("Option A")

- Dedicated role user `_secrets`; daemon becomes a **LaunchDaemon** with `UserName=_secrets`.
- Store moves to files in `/var/db/secrets` (`_secrets`, 0700); values sealed as today;
  key material in files there (0600). Same-user malware can't read it, attach, or kill the daemon.
- **Master key wrapped by a `.biometryCurrentSet` SE key**: daemon unwraps with one Touch ID,
  holds it in memory only, drops it when everything locks / at reboot. Without that touch the
  files are useless even to root or someone with the password. Do NOT use `.userPresence`
  (password fallback reopens the hole). Costs: no Touch ID available ⇒ vault stays locked;
  fingerprint enrollment changes invalidate the key (export backup first). Live root can still
  read daemon memory / trojan the binary — this protects a *locked* vault, not a compromised Mac.
  This is a **proposal the user hasn't accepted yet**; the trade-off offered was "one Touch ID
  after each boot, services run prompt-free until reboot".
- Sockets in `/var/run/secrets/`:
  - `user.sock`, `ssh.sock`: accept only the user's uid (`getpeereid`); today's session-pinned
    rules unchanged.
  - `svc.sock`: services; identity = peer uid; no Touch ID.
- **Touch ID approvals** (a `_secrets` daemon can't show LocalAuthentication UI): the CLI owns an
  SE *signing* key with `.biometryCurrentSet`, public key enrolled at install. Daemon issues a
  challenge (anchor pid/path/start, namespace or grant, nonce); CLI signs it (Touch ID); daemon
  verifies. Malware can trigger the prompt but can't forge approval.
- **Services**: each runs as its own uid `_svc_<name>` via its own LaunchDaemon.
  `secrets grant <svc> movies:KEY movies:MONGODB_URI[environment=production,app=worker]` —
  Touch-ID-approved, stored sealed. `secrets exec-service -- cmd` runs as the service uid, fetches
  over `svc.sock`, hands values over (prefer an fd over env vars), execs.

### Constraints to tell the user / enforce
- A service is only as isolated as its code: its binary/scripts/venv/node_modules must be in a
  location the user account can't write (e.g. `/opt/svc/<name>`, root-owned). Running from
  `~/projects` lets same-user malware edit the code and read the service's secrets.
- Docker containers don't fit the uid model (they run in a VM) — out of scope for now.
- Root on a live, unlocked machine always wins; unattended boot-time services can't be protected
  from root (needs a key usable without a human).

## Phases

0. Probe `.biometryCurrentSet` SE ECDH + sign from the ad-hoc binary (needs the user's finger).
1. Standalone, current daemon: `ProcessAncestry` → `sysctl KERN_PROC_PID`; enforce peer uid on
   all sockets.
2. Relocate to `_secrets` LaunchDaemon + file store + biometry-wrapped master key. `sudo
   scripts/install.sh` creates the role user, dirs, plist. Migration: old daemon streams values
   over a pipe (never to disk) to the new one with one Touch ID; then a purge script removes the
   Keychain items and old key. **Pause for user review of install/migration scripts before
   running anything with sudo.**
3. Touch ID approvals via the signing-key challenge.
4. Services: `add-service` (sudo; creates `_svc_<name>` + plist), `grant`/`revoke`,
   `exec-service`, `svc.sock`.
5. Update README (threat model section is stale), `uninstall.sh`.

## Working notes for the next agent
- The user runs sudo commands themselves in a separate Terminal and pastes output; give them
  one copy-pasteable command.
- Commits use the repo's style (imperative subject, explanatory body); only commit when asked.
- Existing test pattern (from commit `82c12cd`): run a test daemon on its own sockets and
  Keychain prefix (`SECRETS_SOCKET_PATH`, `SECRETS_SSH_AGENT_SOCKET_PATH`) so the real vault
  isn't touched.
