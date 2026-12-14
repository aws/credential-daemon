---
status: draft
created: 2026-12-03
---

# Design: Unix Domain Socket Transport

## Shape

```
client (creds, credsd-client, foreign shim)
   │  resolve endpoint: CREDSD_SOCKET → live private socket → shared socket     (Req 1)
   │  connect, write one line, read one line                                     (Req 10)
   ▼
endpoint  ── bound by init (activation) or by `serve` (fallback)                 (Req 2, 3)
   │
accept loop  credsd-daemon/src/server/uds.rs::serve
   │  slot from a 128-permit semaphore                                           (Req 8.6)
   │  peer_cred() → uid, pid; executable; login uid                              (Req 4)
   │  resolve_caller(uid) → Authorized{uid, root} | Denied(reason) | Unresolved  (Req 5)
   │  PeerInfo built once, moved into the connection task                        (Req 6)
   ▼
serve_connection  read_line_bounded → decode → dispatch(…, Carrier::Uds, &peer)  (Req 8, 9)
   │                bootstrap/login spawned; respond notifications routed
   ▼
dispatch.rs  authorized_uid / credential_access / enumerating_uid / approver_or_owner
             uid keys registry, write lock, login slot, caller-root paths        (Req 5.5-5.7, 7)
```

## Decisions

### 1. The shared endpoint is world-connectable; the uid is the gate

One `credsd`-owned daemon serves every local uid from one socket, and there is no OS group that
enumerates those uids. A mode narrower than `0666` would deny every ordinary uid, not the wrong
ones. So reaching the socket grants nothing, and authorization is the `callers/<uid>/owner` check
on the kernel-reported uid (Requirement 5).

A private endpoint takes the opposite default. Nothing provisioned it for anyone but its owner, so
it is `0600` in a `0700` parent and fails closed for every other uid. The rule keys on the path
alone (`socket_modes`): only the exact shared path, compared after canonicalization, is
world-connectable.

### 2. A denied connection is served, not dropped

Closing a denied connection at accept would look to the client like a daemon that crashed or is
not running, and would send the user to restart a daemon that is fine. Serving it means every
request gets a JSON-RPC error. For credential-addressed methods that error is the same not-found
a missing credential gets, so a denied uid learns nothing about what exists. The reason goes to
the log, where an operator can see it.

### 3. Identity is sampled at accept

`PeerInfo` is built once per connection and cloned into every handler. The CLI and
`credsd-client` open one connection per call, so for them the accept-time sample is the
per-request sample. A long-lived connection keeps its first sample. `credential-retrieval-api`
Requirement 14 asks for re-sampling on every Material-returning request, and that is not built
(Open questions, item 1).

### 4. Activation first, bind as fallback

Under a service manager the endpoint's bind, owner and mode are init's, declared in the unit or
plist that `credsd install` renders from the same `system_socket_path()` / `user_socket_path()`
the client dials. The daemon adopts the inherited descriptor and never chmods it. A manual
`serve` inherits nothing and binds the endpoint itself with the modes of Decision 1. Both paths
end in one `adopt_std_listener` step, so there is one way into the async runtime.

### 5. One request per client connection

`rpc::uds::call` connects, writes one line, reads one line and drops the stream. This keeps client
error handling to one exchange shape (Requirement 10), and it is why accept-time sampling is exact
for the clients this repo ships. Interactive flows keep a connection open because the daemon
streams notifications and reads `credential/bootstrap/respond` back on it.

### 6. Bounded buffering, bounded concurrency, no idle timeout

The daemon reads a line byte by byte over a `BufReader` and stops once it passes 1 MiB, so a peer
that never sends `\n` cannot grow the buffer. A global 128-permit semaphore bounds open
connections, and the accept loop waits for a permit before it accepts. Without that wait, it would
spawn tasks that immediately drop. Long-running sign-ins are bounded separately, one per uid
(Requirement 7.3), because a device flow can block for minutes. There is no idle timeout, because
the daemon is resident (Requirement 3.7) and nothing in it expires a quiet connection.

## Guarantee to mechanism

The table a non-Unix transport maps against. The middle column is the requirement; the right
column is how Unix provides it here.

| Guarantee | Req | Unix mechanism |
|---|---|---|
| Client and daemon agree on the endpoint without reading daemon state | 1 | A fixed path per install shape; `serve --socket` for the daemon, `CREDSD_SOCKET` for clients only; a `stat` probe for a live private socket |
| Shared endpoint admits every local account | 2.1 | `0666` socket in a `0755` directory |
| Private endpoint admits only its owner (and the superuser) | 2.2 | `0600` socket in a `0700` directory; root bypasses mode bits |
| Only one listener answers at the endpoint | 3.3, 3.4 | Trial `connect(2)`; remove the file on refusal |
| The service manager owns the endpoint's lifetime | 3.1 | systemd `.socket` / launchd `Sockets`, adopted via `LISTEN_FDS` / `launch_activate_socket` |
| Identity comes from the kernel, not the client | 4.1 | `SO_PEERCRED` (Linux); `getpeereid` + `LOCAL_PEEREPID` (macOS) |
| Audit names the human behind an elevated peer | 4.5 | `LOCAL_PEERTOKEN` audit uid (macOS); `/proc/<pid>/loginuid` (Linux) |
| Identity is an account, stable across renames and safe in a path | 5.1, 5.2 | Numeric uid; `getpwuid` to a username for the reuse check |
| A uid reaches only state provisioned for it | 5.1, 5.7 | `callers/<uid>/owner` in a tree owned by the daemon's account |
| The superuser can approve without a caller root | 5.6 | uid 0 |
| Per-caller state cannot be addressed by another caller | 7 | `HashMap<u32, …>` and `callers/<uid>/` paths keyed by the kernel uid |

## Where each behavior lives

No code changes. This is a map.

| File | Symbol | Behavior | Req |
|---|---|---|---|
| `crates/credsd-core/src/config/platform.rs` | `system_socket_path` | Shared endpoint path, per OS | 1.6 |
| `crates/credsd-core/src/config/platform.rs` | `user_socket_path`, `user_data_dir` | Private endpoint path inside the user's data dir | 1.6 |
| `crates/credsd-core/src/config/platform.rs` | `socket_path_from_env` | `CREDSD_SOCKET`; blank is unset, relative is ignored with a warning | 1.4 |
| `crates/credsd-core/src/config/platform.rs` | `default_socket_path` | Daemon's bind path: private for a login uid, shared for root and `credsd` | 1.2 |
| `crates/credsd-core/src/config/platform.rs` | `client_socket_path` | Client dial order and its log line | 1.3, 1.7 |
| `crates/credsd-core/src/config/platform.rs` | `callers_dir`, `caller_root`, `provision_caller_for_uid` | Caller-root layout; uid as the only path component; provisioning | 5.1, 5.2, 5.6 |
| `crates/credsd-core/src/config/mod.rs` | `DaemonConfig::validate`, `effective_socket_path` | `socket_path` key validated as absolute; the resolver that reads it has no caller | 1.5 |
| `crates/credsd/src/main.rs` | `Cli::socket` | `--socket` sets `CREDSD_SOCKET` | 1.3 |
| `crates/credsd-daemon/src/install.rs` | `render_socket` | systemd `.socket`: `ListenStream`, `SocketMode=0666`, `SocketUser`/`Group=credsd`, `RemoveOnStop` | 2.1, 3.1 |
| `crates/credsd-daemon/src/install.rs` | `render_plist` | LaunchDaemon `Sockets` entry, `SockPathMode` 438 | 2.1, 3.1 |
| `crates/credsd-daemon/src/install.rs` | `render_user_plist`, `install_user` | LaunchAgent `Sockets` entry, `SockPathMode` 384, `CREDSD_SOCKET` in the daemon env; 104-byte path check | 2.2, 3.1 |
| `crates/credsd-daemon/src/main.rs` | `cmd_serve`, `require_scoped_user` | Refuse root; `--system` requires the `credsd` account; no idle exit | 3.5, 3.7 |
| `crates/credsd-daemon/src/server/mod.rs` | `start` (unix) | Endpoint resolution, activation-or-bind, one `callers_root` for accept and dispatch | 1.2, 3.1, 3.2 |
| `crates/credsd-daemon/src/server/mod.rs` | `start` (not unix) | Refuses `serve`; no TCP fallback | 3.6 |
| `crates/credsd-daemon/src/server/activation.rs` | `activated_listener`, `adopt_systemd`, `adopt_launchd`, `LAUNCHD_SOCKET_NAME` | Adopt init's listener, or `None` for a manual `serve` | 3.1 |
| `crates/credsd-daemon/src/server/uds.rs` | `socket_modes` | Shared vs private modes, by canonical path | 2.3 |
| `crates/credsd-daemon/src/server/uds.rs` | `prepare_socket`, `check_stale_socket` | Fallback bind: create and chmod parent, stale removal, refuse a live daemon, chmod socket | 3.2-3.4 |
| `crates/credsd-daemon/src/server/uds.rs` | `adopt_std_listener` | The one conversion into a tokio listener | 3.1, 3.2 |
| `crates/credsd-daemon/src/server/uds.rs` | `serve` | Connection cap, accept backoff, peer read, caller decision, deny logging, `PeerInfo` | 4, 5.3, 5.4, 6.1, 8.6, 8.7 |
| `crates/credsd-daemon/src/server/uds.rs` | `resolve_caller`, `passwd_lookup` | Deny-by-absence; owner match; the five outcomes | 5.1, 5.3 |
| `crates/credsd-daemon/src/server/uds.rs` | `login_uid` | Audit-only login uid, per OS | 4.5 |
| `crates/credsd-daemon/src/server/uds.rs` | `serve_connection` | Per-connection loop, ordering, decode-failure close, streaming bootstrap/login, respond routing, abort on close | 8.4, 8.5, 8.8, 8.9, 7.3, 7.4 |
| `crates/credsd-daemon/src/server/uds.rs` | `read_line_bounded` | 1 MiB read bound | 8.2 |
| `crates/credsd-daemon/src/server/routes.rs` | `PeerInfo`, `CallerAuth`, `DenyReason` | Peer identity and caller decision types | 4, 5.3 |
| `crates/credsd-daemon/src/server/dispatch.rs` | `Carrier`, `Method`, `exposed`, `dispatch` | Carrier tag, exhaustive exposure table, `-32601` for unexposed | 9 |
| `crates/credsd-daemon/src/server/dispatch.rs` | `authorized_uid`, `credential_access`, `credential_not_found` | Every non-authorized decision misses as not-found | 5.5 |
| `crates/credsd-daemon/src/server/dispatch.rs` | `enumerating_uid`, `approver_or_owner`, `Method::Health` arm | The departures from 5.5 | 5.6 |
| `crates/credsd-daemon/src/server/dispatch.rs` | `Daemon::{registry, caller_state, bootstrap_lock, write_guard, claim_login, callers_root}`, `LoginClaim` | Per-uid caches, write lock, login slot | 7.1-7.3 |
| `crates/credsd-daemon/src/server/bootstrap.rs` | `authorize_for_bootstrap` | `NoRoot` provisioned by bootstrap and import | 5.6 |
| `crates/credsd-daemon/src/server/process_tree.rs` | `binary_path`, `ancestry_field` | Consumers of the accept-time pid (classification is out of scope) | 4.5, 6.3 |
| `crates/credsd-core/src/rpc/codec.rs` | `MAX_LINE_LEN`, `encode`, `decode`, `trim_terminator` | Framing, size bound, batch refusal, `-32700` / `-32600` split | 8.1-8.3 |
| `crates/credsd-core/src/rpc/uds.rs` | `call`, `write_frame`, `read_frame`, `io_failure` | One-shot client exchange; transport failures as unreachable | 10.1, 10.2 |
| `crates/credsd-core/src/rpc/uds.rs` | `call_blocking`, `BLOCKING_TIMEOUT` | 10-second bound for a blocking call | 10.5 |
| `crates/credsd-core/src/rpc/uds.rs` | `error_to_daemon` | A daemon's error maps to the client taxonomy, never to unreachable | 10.4 |
| `crates/credsd-core/src/error.rs` | `DaemonError::Unreachable`, `DaemonError::unreachable` | Endpoint, cause, and advice chosen by `io::ErrorKind` | 10.2, 10.3 |
| `crates/credsd-core/src/credential_resolve.rs` | `fetch_uds` and wrappers | Credential fetch over `call` | 10.1 |
| `crates/credsd-client/src/lib.rs` | `Client::default`, `fetch`, `run_streaming_rpc` | Public crate: same discovery; 1 MiB-bounded fetch; interactive loop | 1.3, 10.6, 10.7 |

## Platform considerations

What follows applies `.agents/rules/platform-one-way-doors.md` to this transport. The Unix
mechanisms are behind one seam, `server/uds.rs` plus `server/activation.rs`, and the dispatcher
takes only a `PeerInfo` and a `Carrier`. That seam is what keeps most of this a two-way door.

### One-way doors

**Mode bits as the access boundary — accepted, for Unix only.** Requirement 2 is stated as "who
can connect", but the code and the install renderers express it only as `(0o755, 0o666)` and
`(0o700, 0o600)`. A platform with no mode bits needs a security descriptor that admits every
interactive account to the shared endpoint and only the owner (plus administrators) to a private
one. "World-connectable, uid is the gate" does not translate directly: on Windows, granting
`Everyone` connect on a pipe also admits network and service logons unless the descriptor
excludes them. Reversing costs a per-platform `socket_modes` equivalent and per-platform install
rendering; the dispatcher is untouched.

**The uid as identity, as a key, and as a path component — the expensive one.** `PeerInfo.uid` is
`Option<u32>`. `CallerAuth::Authorized` carries a `u32`. `Daemon`'s registry, write locks and
login slots are `HashMap<u32, _>` / `HashSet<u32>`. The caller root is `callers/<uid>/`, and
`owner` holds a username resolved by `getpwuid`. The approver is the literal uid 0. A named pipe
authenticates a SID, which is a variable-length string with no integer form, and whose account
name lookup has a different failure model from NSS. A non-Unix transport must either map a SID to
a stable local key that fits these types, or the key type must widen. Widening touches
`routes.rs`, every `authorized_uid` caller in `dispatch.rs`, `bootstrap.rs`, `presence.rs`,
`integrity.rs`, the credential store, and the on-disk `callers/` layout. The layout is persisted,
so widening it is not free even with no forward-compatibility promise. Accepted for now. The
sibling spec has to choose between mapping and widening.

**Socket activation — two-way.** Activation is an optimization of who binds, and `start` already
falls back to a self-bind. A platform without activation uses the fallback path only. What it
must keep is Requirement 3.1's rule that whoever creates the endpoint also sets its access, and
that the daemon never loosens an endpoint it did not create.

**Connect-time pid — accepted, with a known divergence.** `peer_cred()` returns `LOCAL_PEEREPID` on
macOS and the `SO_PEERCRED` connect-time pid on Linux, and the transport samples it once
(Requirement 6). `credential-retrieval-api` Requirement 14 records that the two kernels already
differ on freshness. A non-Unix transport supplies a client process id from the pipe
(`GetNamedPipeClientProcessId`), which is also a connect-time value. The audit field means "pid at
connect" on every platform, and nothing claims more.

**Endpoint as a filesystem path — two-way.** Discovery (Requirement 1) returns a `PathBuf`, and
stale-socket removal and the 104-byte `sun_path` check are filesystem facts. A pipe name is not a
file. There is nothing stale to remove, and a squatter is defeated by creating the first instance
with an exclusive flag, not by a trial connect. Per-platform resolution behind
`platform::*_socket_path` already exists (`runtime_dir()` returns a pipe name on Windows).

### What a non-Unix transport must supply

To meet this spec's guarantees without its mechanisms, a transport must provide:

1. A kernel-attested client identity per connection, unforgeable from the message stream
   (Requirement 4.1), mapped to a stable key the caller-root layout can use (Requirement 5.2).
2. An access rule for the shared endpoint that admits every local interactive account and no
   remote one, and for a private endpoint that admits only its owner and administrators
   (Requirement 2).
3. A "first instance wins" rule that stops a second daemon, or a squatter, from listening on the
   same endpoint name (Requirement 3.3).
4. A refusal to run as the platform's superuser, and a scoped service account for the shared
   endpoint (Requirement 3.5).
5. The platform's equivalent of uid 0 for the approver (`presence-gated-operations`, Platform
   considerations: an elevated administrator token).
6. Byte-stream semantics so the line framing, 1 MiB bound, ordering and streaming of
   Requirement 8 carry over unchanged. Message-mode pipes would change the framing contract.
7. A client error that separates "no endpoint" from "endpoint refused me" (Requirement 10.3).

## Open questions

Behavior the code shows that this spec records as-is but cannot classify as intended, and places
where the code and another spec disagree. None of it is resolved here.

1. **Per-request re-sampling is not built.** `credential-retrieval-api` Requirement 14 AC 1-4 and
   AC 7 require re-sampling `(pid, start_time)` and the binary path on every Material-returning
   request, an audit record on change, and an explicit indeterminate marker on Linux. The
   transport samples once at accept (Requirement 6), and no record marks the Linux sample as
   connect-time. The `uds.rs::serve` doc comment calls this "a later increment".
2. **Denied callers can hold connection slots.** The shared endpoint admits every local uid,
   denied connections are served (Decision 2), the cap is global, and there is no idle timeout.
   Any local uid can hold all 128 slots and stop the daemon from accepting for everyone. It is
   unclear whether that was accepted or overlooked.
3. **`prepare_socket` ignores a failed `chmod` on the socket.** If it fails, the socket keeps the
   mode the umask gave it at `bind`, which can be wider or narrower than Requirement 2. Even when
   the `chmod` succeeds, there is a window between `bind` and `chmod` at that mode.
4. **`prepare_socket` sets the mode of whatever directory is the parent.** With `CREDSD_SOCKET`
   pointing into a shared directory the daemon's account owns, that directory becomes `0700`. In
   one it does not own, `serve` fails with `EPERM`.
5. **`check_stale_socket` removes any file at the path on any connect error but one.** That
   includes a regular file, and an `EACCES` from a socket the daemon cannot connect to. Only a
   successful connect refuses.
6. **A caller decision does not refresh after provisioning.** A connection that bootstraps a
   `NoRoot` uid keeps `Denied(NoRoot)` for its later requests (Requirement 6.2). The shipped
   clients reconnect per call, so nobody sees it. A long-lived client would.
7. **Dispatch resolves caller roots from two sources.** The accept loop and `caller_state` use the
   `callers_root` given to `Daemon`. `status_of`, `provision_caller_for_uid` and several other
   paths in `dispatch.rs` call `platform::caller_root(uid)`, which re-reads `CREDSD_DATA_DIR`. The
   `Daemon::callers_root` doc says the two must not disagree. In production they resolve the same.
8. **The async client call has no deadline and no response bound.** `rpc::uds::call` uses an
   unbounded `read_until` with no timeout, while `credsd-client`'s `fetch` bounds the read at
   1 MiB, and `call_blocking` applies a 10-second deadline. A daemon that accepts and never
   answers hangs an async `creds` command.
9. **The batch refusal names an unexposed method.** `codec.rs` refuses a batch with "use
   environment/credentials", and `environment/credentials` is `-32601` on every carrier.

The items below are places where the code falls short of a requirement this spec keeps. Each is a
code fix to track, not a reason to weaken the criterion.

10. **The daemon reads `CREDSD_SOCKET`.** Requirement 1.2a forbids it; `serve` has no `--socket`
    argument, and the LaunchAgent passes the path through the daemon's environment. Under socket
    activation the adopted listener makes the path moot (3.1), so the exposure is the manual
    `serve` path.
11. **No ancestor check, and modes set by pathname.** Requirement 1.2c. Open questions 3 and 4
    are the same class.
12. **A login-uid daemon with no home falls back to the shared path.** `user_socket_path()` returns
    `None`, and `default_socket_path()` returns the shared path (Requirement 1.2b). For a client
    that fallback is the rule of 1.3; for the daemon it is not.
13. **A missing `credsd` account passes the service-account check.** `require_scoped_user(true)`
    accepts any non-root uid when the passwd entry is absent (Requirement 3.5).
14. **A denied peer can see the busy error.** `serve_connection` claims the per-uid login slot
    before `authorize_for_bootstrap` maps the denial, so an `OwnerMismatch` peer whose uid's slot
    is held gets `PROVIDER_UNAVAILABLE` (Requirements 5.5, 7.4).
15. **Bootstrap, login and `bootstrap/respond` skip the exposure check.** `uds.rs` intercepts them
    before `dispatch(..., Carrier::Uds)`, so their exposure rows do not gate them (Requirement 9.1).
16. **`credsd-client` reports a missing response terminator as a size-limit decode failure.**
    Requirement 10.2a.
