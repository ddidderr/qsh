# qsh

A small SSH replacement built on QUIC. Version 1.0 does three things, and
nothing else:

* **shell** — an interactive login shell with a real PTY, window resizing and
  signals,
* **exec** — run a command remotely with stdin/stdout/stderr passed through
  byte for byte,
* **rsync** — because of the above, `rsync -e qsh` just works.

qsh is not an ssh clone. It is new software with its own design decisions,
and it is deliberately kept simple. Where it behaves like ssh, that is because
the behaviour is right for qsh, not to match ssh: it accepts none of ssh's
options or flags for compatibility's sake, and an ssh option it does not have
is an error, never silently ignored.

Everything runs over a single QUIC connection: TLS 1.3 by construction, one
UDP port, no head-of-line blocking between sessions, and connection migration
if your laptop changes network.

```
rsync -e qsh -av ./data/ server:/backup/data/
qsh server                     # interactive shell
qsh server uptime              # remote command
```

## Why QUIC, and why quinn

SSH multiplexes its own channels over one TCP stream, so a stalled channel
stalls everything. QUIC gives us streams, flow control, encryption, and
0-RTT-style fast reconnects for free, and it survives the client's IP address
changing. What is left for qsh to implement is only the part that is actually
about remote execution.

Among the Rust QUIC stacks, [quinn](https://github.com/quinn-rs/quinn) is the
one that fits this program. qsh's entire authentication model is a pair of
custom rustls certificate verifiers, and quinn accepts a `rustls::ClientConfig`
and `rustls::ServerConfig` directly, so they drop straight in. It is
tokio-native and its streams are `AsyncRead`/`AsyncWrite`. The cryptography
underneath is aws-lc-rs, the one rustls provider with ML-KEM and ML-DSA; it
is C, so building qsh needs a C compiler.

[quiche](https://github.com/cloudflare/quiche) is sans-I/O: you drive the
socket loop, timers and loss recovery yourself, and it builds against
BoringSSL. Its centre of gravity is HTTP/3, which qsh does not want.
[s2n-quic](https://github.com/aws/s2n-quic) would work, and has a good mTLS
story, but custom certificate verification goes through a provider
indirection rather than rustls directly.

## Install

```
cargo install --path . --locked # installs qsh and qsh-server
```

Requires Linux and Rust 1.88+, which is what the pinned dependency graph in
`Cargo.lock` needs. `just msrv` builds and tests with that version.

## Setup

Three commands on each side, once.

### On the server

```
sudo qsh-server keygen
sudo qsh-server serve            # or run it under systemd, see below
```

`keygen` writes `/etc/qsh/server.crt`, `/etc/qsh/server.key` (mode 0600), a
default `/etc/qsh/qsh-server.toml`, and creates `/etc/qsh/authorized/`. It
prints the host key fingerprint.

Without root, everything moves to `~/.config/qsh-server` and the server can
only run sessions as the account it runs under. It cannot bind the default
port either: give it one from 1024 up with `listen` or `--listen`, and
clients the same with `-p`.

`serve` runs in the foreground; stop it with Ctrl-C. It ignores SIGHUP, so
closing the terminal leaves it running, holding the port, with nowhere to log.

### On the client

```
qsh keygen
```

This writes `~/.config/qsh/id.crt` and `~/.config/qsh/id.key` (mode 0600) and
prints your fingerprint.

### Authorize the client

Copy `id.crt` to the server, then:

```
sudo qsh-server authorize alice-laptop.crt --user alice
```

That maps this key to the local account `alice`. It takes effect within a
second — no restart. Useful variations:

```
# Status key: admit only this executable (all its options remain available)
sudo qsh-server authorize status.crt --user monitor --command /usr/bin/uptime

# temporary login: kill this key's remaining session descendants at session end
sudo qsh-server authorize guest.crt --user guest --kill-session-processes

sudo qsh-server list
sudo qsh-server revoke alice-laptop
```

### First connection

```
qsh server
The authenticity of host 'server:303' cannot be established.
Key fingerprint is sha256:1f0c….
Are you sure you want to continue connecting (yes/no)? yes
```

The fingerprint is stored in `~/.config/qsh/known_hosts`. To skip the prompt
(and the guesswork), pin it in advance with the value `qsh-server keygen`
printed:

```
qsh known-hosts add server:303 sha256:1f0c…
```

## rsync

`rsync` needs a transport that starts a program on the far side and connects
its stdin/stdout. That is exactly qsh's exec mode:

```
rsync -e qsh -av ./data/ server:/backup/data/
rsync -e 'qsh -p 4242' -av ./data/ server:/backup/data/
```

rsync invokes `qsh [-l user] host rsync --server …`. qsh forwards those
arguments as a **structured argument list** — the remote side executes the
program directly with `execvp`, never `sh -c` on a re-joined string. There is
no quoting layer to get wrong and nothing for a crafted filename to escape
from. Nothing in the data path translates newlines or touches encodings.

Note that this also means the remote command is *not* shell-expanded. If you
want globbing or redirection, ask for it explicitly:

```
qsh server sh -c 'echo hello > /tmp/out'
```

rsync 3.2.4 and later escape remote paths for the remote shell that ssh
would start. qsh starts none, so a remote path with spaces or shell
metacharacters would arrive with literal backslashes and name a different
directory. Pass `-s` (`--secluded-args`), or set `RSYNC_PROTECT_ARGS=1`, and
rsync sends the paths inside its own protocol instead:

```
rsync -e qsh -s -av ./data/ 'server:/backup/my data/'
```

If a network outage cuts a transfer, the remote rsync cannot tell that its
client is gone. It runs on until the server's idle timeout (60 seconds by
default) and is then hung up. With `--partial`, and so with `-P`, it then
moves the partial file it was writing to the destination name, over whatever
a quick retry put there in the meantime, and nothing reports it. Keep partial
files apart with `--partial-dir`, or wait out the idle timeout before you
retry:

```
rsync -e qsh -P --partial-dir=.rsync-partial -av ./data/ server:/backup/data/
```

## git

git hands its ssh program the remote command as one string,
`git-upload-pack '/srv/repo.git'`, for a remote shell to parse, and adds
ssh's `-o SendEnv=GIT_PROTOCOL`. qsh starts no shell and takes no `-o`, so
give git a wrapper that asks for a shell and drops the option:

```
#!/bin/bash
# qsh-git: git passes ssh's -o options, then the remote command as one
# string, for a shell.
args=()
while [ $# -gt 1 ]; do
    case $1 in
        -o) shift 2 ;;
        *) args+=("$1"); shift ;;
    esac
done
exec qsh "${args[@]}" sh -c "$1"
```

```
export GIT_SSH_COMMAND=qsh-git GIT_SSH_VARIANT=ssh
git clone server:repo.git
git clone ssh://server:303/srv/repo.git
```

`GIT_SSH_VARIANT=ssh` makes git pass the port of an `ssh://` URL as `-p`.
Without `GIT_PROTOCOL` on the server, git speaks its original protocol
(v0), which every git server understands.

## Security model

There is no password authentication, no PKI, and no CA. Both sides hold a
long-lived self-signed **ML-DSA-87** certificate.

Every connection uses one fixed set of algorithms, and nothing is negotiable:

| Job | Algorithm |
|---|---|
| Key exchange | SecP384r1MLKEM1024: ML-KEM-1024 and ECDH on P-384 combined (RFC 10024) |
| Signatures, both identities | ML-DSA-87 |
| Encryption | AES-256-GCM (TLS 1.3, SHA-384) |
| Fingerprints | SHA-256 |

The key exchange is a hybrid: a session stays secret as long as either half
holds. ML-KEM-1024 protects traffic recorded today from a future quantum
computer. ML-KEM is also young, and P-384 is there in case a flaw is found in
it; that protection lasts only until P-384 itself can be broken. P-384 is one
of the two curves NSA's advisory of December 2026 does not flag, unlike X25519
and P-256. CNSA 2.0 has the same ML-KEM-1024 and ML-DSA-87, but asks for
ML-KEM-1024 alone, so qsh does not follow that profile.

Signatures are ML-DSA-87 alone. A forged signature only helps during a
handshake, so a later break of ML-DSA does not expose past sessions.

A peer that offers anything else, including either half of the key exchange
alone, fails the handshake, and a certificate or key of any other type is
refused when it is loaded. QUIC's Initial packets use AES-128-GCM under keys
anyone can derive from the packet (RFC 9001); they hide nothing and carry no
secret. The TLS library needs AES-128-GCM listed for them, so it appears in
the handshake's offer, but both ends refuse a connection that settles on it.

[`THREAT_MODEL.md`](THREAT_MODEL.md) lists the attackers qsh defends
against, the boundaries it promises, and the trade-offs already decided.

| Direction | What is checked |
|---|---|
| Client → server | The server's public key must match the pinned fingerprint in `known_hosts`, and the certificate must be inside its validity window. |
| Server → client | The client's public key must be present in `authorized/`, and its certificate must be inside its validity window. |

* Fingerprints are `sha256:` over the certificate's SubjectPublicKeyInfo, so
  renewing a certificate for the same key does not invalidate a pin.
* A certificate outside its validity window is refused in both directions,
  including on a client's very first connection to an unknown host.
* **Certificate expiry is not what bounds an authorization.** Because the
  server pins a public key, anyone holding the matching private key can
  self-issue a fresh certificate with a later `notAfter` and the fingerprint
  still matches. If you want an authorization to lapse, give it a deadline the
  server owns:

  ```
  sudo qsh-server authorize alice-laptop.crt --user alice --expires-in-days 90
  ```

  That deadline is recorded in `authorized/<name>.toml` and enforced
  independently of whatever certificate the client presents. `qsh-server list`
  shows the remaining time.
* Deleting `authorized/<name>.crt` (or `qsh-server revoke <name>`) takes
  effect after the next reload and policy check, normally within two seconds,
  without a restart. The key's connections close and the server logs each
  one; the client prints `authorization withdrawn or expired`. A session the
  server is still checking at that moment may be refused instead, with status
  126 and `client authorization was withdrawn`. The server signals each
  session's initial process group. A PTY shell can put a
  foreground job in a different group; that job may survive if it ignores
  the terminal hangup.
* `--command` turns interactive shells off for the key, since a shell runs
  any program; `--shell` allows them as well.
* `--command` filters the executable name, not its arguments, subprocesses,
  filesystem access, or other capabilities. In particular, allowing `rsync`
  does **not** create an rsync-only account: its `-e`/`--rsh` options can run
  arbitrary programs. Editors, interpreters, and many other tools also have
  command execution features. Use a dedicated constrained Unix account and an
  administrator-maintained wrapper that validates the complete argument grammar
  when application confinement is required. qsh does not supply that sandbox.
* Command restrictions only protect the server's state when the authorized
  account cannot write that state. If a non-root server and a remote session
  run as the same Unix user, even a session admitted only to rsync can rewrite
  its `authorized/` entries or host key. For restricted keys, keep the server's
  state root-owned and authorize a different, non-root target account. A key
  authorized to log in as root has administrator access by design.
* Private keys are written 0600 and refused at load time if they are group- or
  world-readable.
* Client authentication is mandatory; TLS 1.3 only. Unvalidated peer addresses
  are made to complete a QUIC retry before the server does any work for them.
* A key restricted with `--command` is matched against the whole of `argv[0]`,
  never its basename: the authorized account can write files, so permitting
  `/tmp/tool` because it ends in `tool` would permit a replacement executable.
  A bare name is resolved through the server's own fixed
  `PATH`; to allow a program elsewhere, authorize its absolute path.
* A session is torn down with its connection. A client ended by a signal
  closes the connection on its way out, from its request for the session on.
  If the client is killed outright (`SIGKILL`), crashes, or loses the
  network, the server notices when the QUIC idle timeout expires (60s by
  default, with 15-second keep-alives).
  Either way it signals the session's process group `SIGHUP`, then `SIGTERM`,
  then `SIGKILL`. That watch stays up for the whole session, including while
  the last of the output is still draining, so a descendant that outlives the
  command it was started from is cleaned up too.

  For an ordinary key, an intentional detached job may survive. PTY job
  control or `setsid` can move work to another process group, beyond those
  signals. This is useful for normal shell access.
* `--kill-session-processes` opts one key into stricter cleanup. On Linux
  cgroup v2, qsh puts each of its sessions in a root-owned cgroup before the
  remote command starts. When the session ends, including a successful exit,
  disconnect, expiry, or revocation, qsh uses `cgroup.kill` to kill processes
  still in that session cgroup, even if they changed process group or called
  `setsid`. If qsh cannot create, attach, or kill the cgroup, the restricted
  session fails instead of silently becoming an ordinary one. This requires
  a root daemon, a non-root target account, Linux 5.14+ with cgroup v2, and
  a writable delegated service cgroup (`Delegate=yes` under systemd). qsh
  does not grant the target account write access to the cgroup tree. It also
  sets Linux `no_new_privs` and clears inheritable and ambient capabilities for these
  sessions, so `sudo`, setuid programs, and file capabilities cannot grant
  new privilege through this login.

  When the remote leader exits, qsh kills remaining processes in its cgroup
  before draining buffered output; a detached writer cannot hold a restricted
  session open forever. A hard daemon crash may leave an empty
  `qsh-restricted/session-*` cgroup directory, even if the service manager
  killed its processes. Empty leftovers can be removed by the server owner.

  This controls that session's descendants, not every process the account
  can start. A user with root or cgroup administration rights from another
  path, or access to another launcher such as a user service, cron, or a process already
  running as that UID may start work outside the session cgroup. Use a
  dedicated constrained account when persistence must be restricted. Normal
  keys retain their existing detached-job behavior. A policy change from
  ordinary to restricted ends existing sessions; a later session starts in
  the cgroup. If a standalone daemon is killed abruptly, its in-process
  cleanup cannot run; the supplied systemd unit's `KillMode=control-group`
  supplies the crash boundary.
* Work is bounded before anyone has authenticated: peers must complete a QUIC
  retry to prove their address, on every connection (the server issues no
  tokens that would let a later one skip it), a handshake has 5 seconds to
  finish, and a session stream has 10 seconds to say what it wants.
  Handshakes in flight (32) are budgeted separately from established
  connections (256), so half-open attempts cannot eat the budget that
  established sessions run on.
  Within the handshake budget, no single source address may hold more than 4
  slots at once, which is what keeps one address from filling the pool and
  locking out everyone else — separate budgets alone would not do that.
  Over IPv6 the whole /64 counts as one source address: a single IPv6 host
  can use every address in its /64.
  After authentication, one client key may hold at most 32 established
  connections, leaving room for other authorized keys.
  Independently, at most 128 sessions in total and 32 per key can be preparing,
  running, or cleaning up. A session holds its budget until its blocking work,
  child, I/O tasks, and cleanup have ended; reconnecting does not reset it.
  Excess streams are reset promptly. Output queues hold at most eight 64 KiB
  chunks per session, with separate QUIC transport buffers.
  Memory has a ceiling, not a quota: QUIC may hold up to 8 MiB of unread
  input per session and 32 MiB of unacknowledged output per connection. At
  the limits above that is about 1.3 GiB for one key and about 9 GiB for the
  whole server.
  Over-limit connections are dropped silently rather than answered, and
  failures before authentication are counted and reported in batches rather
  than logged one line per attempt.
  Live diagnostics use a bounded queue and a dedicated writer. Peer-triggered
  detail, such as session errors, shares a global limit of 16 messages per
  second, with periodic suppression counts. Logins, withdrawn or narrowed
  authorizations, admission counters, and failed `cgroup.kill` attempts do
  not draw on that budget, so a flood of failing sessions cannot silence them.
  They still share the bounded queue; a line that finds it full is dropped and
  counted as suppressed. While stderr is blocked, the newest
  authorization-reload warnings wait in a small backlog. Logging is best
  effort: a failed write is not retried. A full log pipe cannot block session
  handling, authorization reload, or a stop.

  This is a fairness reservation, not a rate limit: nothing is remembered
  after an attempt ends, so there is no per-address table to grow or expire.
  It bounds concurrency, not attempt rate, and it says nothing about a
  distributed flood from many addresses — for that, put the port behind
  whatever the host already uses for the rest of its services.

  Clients behind one NAT address, or in one IPv6 /64, share 4 handshake
  slots. An attempt over the limit gets no answer, and the client sends it again on
  QUIC's retransmission timer, about 1, 3 and 7 seconds after the first. So
  when many clients behind one address connect at the same moment over a WAN
  path, about four get in per retry: of 32 at once, about 16 log in, and a
  longer `--connect-timeout` lets no more in. The rest fail, usually with
  `timed out`. Stagger such bursts.
* A key's policy is re-read for every session, not captured when the
  connection was made, so revoking a key also cuts off the connections it
  already has. A change that no longer allows a running session (shells or
  commands switched off, its program dropped from `allowed_commands`, another
  account or cleanup policy) ends that session at the next policy check: the
  client prints that the key's permissions changed and exits 255, and the
  server logs which key lost what.
* qsh does not use PAM or the shadow file. An expired or locked account,
  `/etc/nologin` and login records (`utmp`, `wtmp`, `last`) play no part:
  a key's authorization is the only gate. Withdraw it with `qsh-server
  revoke`, or give it a deadline with `--expires-in-days`.
* The client cannot set arbitrary environment variables. Only `TERM`, `LANG`,
  `COLORTERM`, `LC_*` and `QSH_*` survive; `PATH` is fixed by the server. The
  remote process gets a fresh session (`setsid`) and, when root, a full
  privilege drop of real, effective and saved IDs, verified before `exec`.
  It also gets a kernel session keyring of its own, as `pam_keyinit` gives an
  sshd session: sessions hold neither the daemon's keyring nor each other's.
  A session is refused if the kernel will not create one, except where there
  are no keyrings to share: a kernel built without them, or a container whose
  seccomp profile blocks `keyctl` (Docker's default).
  The home directory is entered after the drop, as the account: a home it may
  not enter refuses the session. One that is not there starts the session in
  `/`, with `HOME` still naming it, as sshd does. The daemon itself never
  looks at the path: asked as root, whether it exists is more than the
  account may know.
  The supplementary groups are resolved *before* the fork: looking them up
  afterwards would mean calling NSS in a forked child, which is not
  async-signal-safe and deadlocks under LDAP or SSSD.
  Linux inheritable and ambient capabilities are cleared for every child,
  including when a non-root daemon already has the requested UID. Ordinary
  sessions can still use the account's setuid and file-permitted-capability
  programs; `no_new_privs` remains specific to `--kill-session-processes`.
  A non-root daemon inherits its account's supplementary groups at startup and
  cannot reset them. Restart it after removing group membership, and do not
  grant service-specific supplementary groups that remote sessions should lack.
* Accounts and groups come from NSS (`/etc/passwd`, LDAP, SSSD) and are looked
  up afresh for every session. While a directory does not answer, a session
  for one of its accounts waits out the NSS module's timeouts, holding its
  place in the session budget, and then fails with status 126 and
  ``looking up user `alice`: ENOENT: No such file or directory``: glibc reports
  a source it cannot reach as `ENOENT`, so this reads like a missing account.
  A local account's session can wait for its group lookup too, and then starts
  without its directory groups. root needs no directory lookup and is not
  affected. Give the NSS module finite timeouts; nslcd's `timelimit`, for one,
  waits for ever by default. A stop or restart does not wait for stuck lookups.

What 1.0 does **not** have, on purpose: port forwarding, agent forwarding, X11
forwarding, `sftp`, jump hosts, certificate authorities, host key rotation
helpers, or Windows support.

## Configuration

`/etc/qsh/qsh-server.toml`:

```toml
listen = "[::]:303"         # UDP; every IPv4 and IPv6 address
idle_timeout_secs = 60      # also how quickly a killed client is cleaned up
keepalive_secs = 15
```

`[::]` is one socket for both address families; on a kernel without IPv6 it
is IPv4 alone. `0.0.0.0` is IPv4 only. The port is below 1024 so that only
root can bind it. On a port from 1024 up, any local user can take the
server's place whenever the daemon is down: a client that has pinned the host
key refuses the impostor, a client connecting for the first time cannot tell.

Where "only root" starts is a kernel setting,
`net.ipv4.ip_unprivileged_port_start`: 1024 unless changed. Docker changes it
to 0 in every container that has its own network namespace, which is the
default, so there any account in the container can bind 303 as well. Give the
container the usual value back:

```
docker run --sysctl net.ipv4.ip_unprivileged_port_start=1024 …
```

`qsh-server serve` warns at start when its port is one that any local account
can bind, whichever of the two is the reason.

An absent default configuration file uses the built-in defaults. An explicitly
selected `qsh-server serve --config FILE` must exist and be readable and valid;
otherwise startup fails.

QUIC uses the smaller of the two peers' idle timeouts. The qsh client currently
offers 60 seconds, so increasing the server value above 60 does not extend a
qsh connection's outage tolerance. Lower server values still take effect.
Keep-alives keep a reachable, otherwise quiet session active.

`/etc/qsh/authorized/<name>.toml`, written by `authorize` and editable by hand:

```toml
user = "alice"
allow_shell = true
allow_exec = true
allowed_commands = []       # empty: any executable; entries match argv[0], not arguments
kill_session_processes = false # true: cgroup cleanup for each session
key_fingerprint = "sha256:…" # the key this policy was written for
# expires_at_unix = 1793491200   # optional; set by --expires-in-days
```

An authorization is two files — `<name>.crt` and `<name>.toml` — and each is
written atomically. `key_fingerprint` ties them together: if a crash or a
half-finished edit ever left a certificate paired with a policy written for a
different key, a current entry is refused rather than applied. Policies created
before `key_fingerprint` existed remain accepted with a warning for upgrade
compatibility; re-run `qsh-server authorize` for each legacy name to bind it to
its key.
`authorize` publishes only the parsed certificate it fingerprinted; embedded
private keys, unrelated text, and later changes to the submitted path are not
copied into the authorization store.

An entry the server cannot use is named in a warning and skipped, and the
others are not affected: a certificate copied in by hand that is damaged,
holds another kind of key, or is one the handshake would refuse, or a policy
that cannot be read. `authorize` refuses such a certificate in the first
place.

Two authorization names may not hold the same public key. If concurrent or
interrupted administration leaves duplicate fingerprints on disk, the server
refuses every conflicting entry instead of choosing one by filename. `list`
marks all of them as conflicts; `authorize --force` or `revoke` removes every
alias while management commands are serialized by an advisory lock. If a
management process stops partway through, a denial marker keeps that key
inactive. Revocation markers remain as tombstones; an explicit later
`authorize` for the same key removes its marker only after the new pair is
complete. The lock file (`authorized.lock`, beside the directory) is kept
mode 0600, because anyone who can open it could hold it. The running server
never waits for it: while a management command holds it, the once-a-second
reload is skipped and retried.

Environment overrides for both binaries: `QSH_HOME` (client directory) and
`QSH_SERVER_HOME` (server directory); `qsh-server --dir` and `qsh -i` do the
same per invocation.

qsh-server reads `qsh-server.toml`, the host key and certificate, and its
command line and environment only at startup; restart it to apply a change,
which ends running sessions. `authorized/` is re-read every second, so
`authorize`, `revoke` and edits there need no restart. Accounts and groups
are looked up for every session.

## Client reference

```
qsh [options] [user@]host [command [args...]]
```

| Option | Meaning |
|---|---|
| `-p, --port PORT` | UDP port, default 303 |
| `-l USER` | Log in as USER; must match what the server authorized |
| `-i, --identity DIR` | Directory holding `id.crt`/`id.key` |
| `-t` / `-T` | Force / forbid a remote terminal |
| `-E, --setenv K=V` | Send one environment variable |
| `--accept-new` | Pin an unknown host key without asking |
| `--refuse-new` | Never pin automatically |
| `-4` / `-6` | Restrict to IPv4 / IPv6 |
| `--connect-timeout SECS` | Deadline per address, default 10 |
| `-n` | Send EOF without reading local stdin |
| `-q`, `--quiet` | Suppress qsh's own messages |

Subcommands: `qsh keygen`, `qsh fingerprint`, `qsh known-hosts list|add|remove`.

Options go before the host: everything after it is the remote command, so
`qsh host ls -l` runs `ls -l` and `qsh host -p 303 true` runs `-p` remotely.
There is no ssh-style `-o`, `-v`, `-C`, `-a` or `-x`; each is an unknown option
like any other. Choose the host-key policy with `--accept-new` or
`--refuse-new`.

A host name that resolves to several addresses is tried with a 250 ms stagger,
at most two attempts at once, and an interleaved IPv6/IPv4 order. Each address
gets its own connect timeout, so a dual-stack name still works when only one
family is reachable.

The server gives each login 5 seconds to finish its QUIC handshake, and a
longer `--connect-timeout` cannot extend that. In testing at 50 ms each way,
logins were reliable up to 20% loss each way, about half failed at 50%, and
most failed from 60%. A path with a round trip of 5 seconds or more cannot log
in at all. When the server ends a login this way, qsh says so.

Host pins normalize DNS case, IP address spelling, and numeric ports. Existing
equivalent entries with conflicting keys fail closed. A DNS name ending in `.`
remains distinct: its absolute lookup must not be confused with resolver search
domain behavior. DNS aliases are not merged, and neither are IPv6
interface-name and numeric-zone aliases (`fe80::1%eth0` and `fe80::1%2` are
separate pins). An unpinned alias follows the configured first-connection
policy.

In an interactive session, `~.` at the start of a line disconnects locally and
restores the terminal immediately, with exit status `255`; it does not wait for
the remote process or server to cooperate. The server observes the disconnect
and performs its usual cleanup. `~~`
sends a literal tilde — as in ssh. The escape is disabled whenever there is no
terminal, so binary streams are never interpreted.
During terminal backpressure the client keeps reading escapes with a bounded
4 MiB pending-input buffer. If it fills, the session fails explicitly rather
than silently dropping input or blocking local escape. Piped input uses normal
backpressure.

`qsh -t host cat < file` works: a terminal has no half to close, so end of
input is delivered as the line discipline's EOF character — twice, because the
first one only flushes a partial last line. A program that puts the terminal
into raw mode sees those as data, exactly as it would under ssh.

Like ssh, a command that leaves a background process holding its stdout keeps
the session open until that process exits — the output still belongs to you.
Detach it explicitly if you do not want to wait:

```
qsh server sh -c 'nohup ./daemon >/dev/null 2>&1 &'
```

An interactive session is different, because a terminal has no equivalent of
"the last writer closed it": a job you background with `&` keeps the terminal
open after the shell exits. So the session does not wait for the terminal:
`exit` or Ctrl-D delivers what the shell printed and returns you to your prompt
at once, with the shell's exit status. Only a job that writes to the terminal
more than ten times a second, or a connection too slow to take the shell's last
output, can hold that up, for at most two seconds however fast the job writes;
output already on its way still arrives first. If a background job, or any
other process, still has the terminal open at that point, the rest of the
output is dropped, the shell's own last lines included, and you still get the
shell's status. With nothing else on the terminal, output that could not be
sent by then makes the status 255. The
background job keeps running, as after `exit` in a local terminal, but its
later output goes nowhere. A key with `kill_session_processes` ends it
instead. A session that ends abnormally
(`~.`, a lost connection) hangs up the shell, and bash passes that on to its
`&` jobs; `nohup`, `setsid` or `disown` keeps a job running.

qsh exits with the remote command's exit status, `128+n` if it died from
signal `n`, and `255` for its own failures — the convention scripts and rsync
expect from a remote shell. As from a shell, a remote program that does not
exist gives `127`, and one that cannot be executed, or that the key may not
run, gives `126`.

qsh catches signals from the moment it asks the server for the session,
because from then on the remote command may be running. When a signal ends
qsh, qsh restores the terminal and closes the connection first, so the server
ends the remote command at once, and it exits with `128+n`. Without a
terminal, INT and TERM (Ctrl-C, or a supervisor stopping qsh) go to the
remote command instead, and its status becomes qsh's. One that arrives before
the server has answered goes to the command as soon as it has started. A
second INT or TERM before the command has ended ends qsh, so pressing Ctrl-C
again gets you out even when the network has gone. The same signal again
within 0.2 s counts as the first: `timeout` sends its signal to qsh and to
qsh's process group. Without a terminal, any other signal that was ignored
when qsh started stays ignored: `nohup qsh host cmd` survives a hangup.
While qsh is still connecting, nothing runs for it yet, and a signal ends it
as it ends any program.

## Running under systemd

```ini
[Unit]
Description=qsh server
After=network.target
# Keep retrying, for example until the listen address exists.
StartLimitIntervalSec=0

[Service]
ExecStart=/usr/local/bin/qsh-server serve
Restart=on-failure
RestartSec=2s
# The server must start as root to switch to the target user.
User=root
Delegate=yes
KillMode=control-group

[Install]
WantedBy=multi-user.target
```

A server that cannot start exits, and systemd tries again every two seconds
for as long as it takes; each try logs why it failed. A `listen` address that
arrives after boot (a DHCP lease, a floating IP) is served within a couple of
seconds of appearing. Without `StartLimitIntervalSec=0`, systemd gives up after
five starts within ten seconds, a `systemctl restart` included, and the unit
stays failed. The repository ships this unit, with comments and a few more
settings, as `contrib/qsh-server.service`.

Open the port with `ufw allow 303/udp` (or the nftables equivalent) — UDP,
not TCP. This is the single most common reason a first connection times out.

qsh-server has nothing to reload, so the unit has no `ExecReload=` and
`systemctl reload qsh-server` is refused; after changing `qsh-server.toml`,
run `systemctl restart qsh-server`. SIGHUP is ignored: the server logs that
there is nothing to reload and keeps serving. A stop or restart closes every
connection first, so clients exit at once saying the server is shutting down.
qsh-server is gone within a few seconds, even while journald is not reading or
account lookups are stuck. A detached job of a session that ignores SIGTERM
still holds the stop until systemd's `TimeoutStopSec=` kills it.

## Protocol

One QUIC bidirectional stream per session. Frames are
`[kind: u8][length: u32 big-endian][payload]`:

| Kind | Payload |
|---|---|
| `Request` | version, user, argv (or none for a login shell), PTY request, environment |
| `Started` / `Error` | server's verdict on the request |
| `Stdin` / `Stdout` / `Stderr` | raw bytes, never transformed |
| `StdinEof` | close the remote stdin |
| `Resize` | new terminal geometry |
| `Signal` | signal name, delivered to the remote process group |
| `Exit` | exit code and signal |

Structured payloads use [postcard](https://docs.rs/postcard); the three data
kinds carry raw bytes. ALPN is `qsh/1`.

Request metadata is limited to 64 KiB, 1,024 arguments, and 64 environment
entries. Arguments and environment values may each contain at most 16 KiB;
user names, environment names, and terminal types at most 256 bytes. Collection
and string limits are enforced during decoding, before allocation. Data frames
retain their 1 MiB limit. The first frame must be a Request; its kind and length
are checked before accepting its payload. Invalid frames are rejected rather
than truncated. An authenticated qsh/1 peer whose request exceeds these limits
receives a bounded `Error` followed by exit status 126; the connection remains
usable for later valid session streams.

## Development

```
just            # list every recipe
just check      # fmt-check + pedantic clippy + all tests
just demo-setup # a throwaway server and client under target/sandbox
just demo-serve # run it; then `just demo-shell` or `just demo-run uname -a`
```

The end-to-end tests start a real `qsh-server` on a loopback UDP port and
drive the real `qsh` binary against it, including a binary round trip and, if
`rsync` is installed, an actual `rsync -e qsh` transfer.

The multi-host suite in [`e2e/`](e2e/README.md) goes further: Docker
containers as separate machines, `qsh-server` under the shipped systemd unit,
a network simulator that loses, delays, reorders and re-addresses traffic,
and real rsync, tar and terminal sessions. `just e2e` runs it;
[`e2e/TEST_PLAN.md`](e2e/TEST_PLAN.md) lists what it checks and why.

### Checks before merging

There is no hosted CI. `just verify` runs everything that must pass before a
change reaches `main`, with `--locked` throughout:

- `just check`: rustfmt, pedantic clippy with warnings as errors, and the
  tests (the end-to-end tests need rsync installed).
- `just msrv`: a check that the declared MSRV still matches the lockfile,
  and the tests on that version.
- `just test-root`: the tests that need root. Without root the privilege-drop
  path is never executed, since an unprivileged server never switches
  account, and the session cgroup needs a delegated systemd scope.
- `just audit-deps`: `cargo audit --deny warnings`, so an advisory or an
  unmaintained dependency stops the merge rather than waiting to be noticed.
  An advisory is fixed by updating the dependency.
- `just e2e-plan` and `just e2e`: the test plan agrees with the scenarios,
  and the multi-host suite passes, slow scenarios included.

### Lints

The crate builds clean under `clippy::pedantic` with warnings as errors, and
`unwrap`, `expect`, `panic!`, `todo!`, slice indexing and integer division are
**denied** outside of tests — a remote-shell daemon should not carry panic
paths that a lazy `unwrap` put there. Lock poisoning is handled rather than
unwrapped (the `sync` helpers in `src/lib.rs`), so a panic inside a dependency
cannot lock every future session out.

`unsafe_code` is denied crate-wide. It cannot be avoided altogether — PTY
ioctls, raw-fd reads and writes, `kill(2)`, and the `pre_exec` hook that runs
`setsid` plus `setgroups`/`setgid`/`setuid` between fork and exec have no safe
equivalents — so every exception carries its own
`#[allow(unsafe_code, reason = ...)]`. They are confined to small syscall
boundaries in `pty`, `child`, `cgroup`, and `server`; `just audit-unsafe` prints
the current reasons and per-file counts:

```
$ just audit-unsafe
unsafe_code is denied crate-wide; every exception is justified:
  - TIOCSWINSZ is an ioctl with no safe wrapper
  - kill(2) has no safe wrapper; pid comes from our own child
  - pre_exec is inherently unsafe: its closure runs between fork and exec
  ...
  - statfs is needed to verify the kernel cgroup v2 filesystem
  - waitid with WNOWAIT preserves the child PID until cleanup
  ...
```

## License

MIT.
