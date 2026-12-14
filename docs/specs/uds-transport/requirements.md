---
status: draft
created: 2026-12-03
---

# Requirements: Unix Domain Socket Transport

## Summary

The daemon serves its whole API, line-delimited JSON-RPC 2.0, on one local endpoint: a Unix
domain socket. This spec states what that endpoint guarantees and how a client reaches it. Each
requirement states the guarantee first, in terms of what it protects, and then the Unix mechanism
that provides it. A transport on another platform is held to the guarantee, not to the mechanism.

The transport's job is narrow. It delivers bytes, frames them into messages, and attaches to each
connection an identity that the kernel vouches for. What a request means, and whether it is
allowed, belong to the dispatcher and the specs that govern each method.

## Threat model

The adversary is a local process running under some uid. It can connect to any endpoint the
operating system lets it reach, send any bytes, hold connections open, and run under any uid it
already has. It cannot make the kernel misreport which uid owns its end of a connection.

The transport protects three things against that adversary:

- **Isolation between uids.** A connection reaches only the state of the uid the kernel reports
  for it. No byte a client sends can change which uid that is.
- **Non-disclosure of other uids.** A connection from a uid the daemon does not serve learns
  nothing about what the daemon holds, beyond the fact that a daemon answers.
- **Integrity of the identity record.** Every request carries the peer identity sampled from the
  kernel, never one supplied by the client.

It does not protect availability against that adversary. Any uid that can reach a shared endpoint
can occupy connection slots (Requirement 8.6). It does not stop a process from passing a connected
descriptor to another process under the same uid, which is the limit `credential-retrieval-api`
Requirement 14 records.

## Terminology

- **Endpoint** — the socket file a daemon listens on and a client dials.
- **Shared endpoint** — the endpoint of a system install, at the platform's system socket path,
  served by a daemon running as the `credsd` service account for every local uid.
- **Private endpoint** — any other endpoint: a macOS user-scoped install's socket, a manual
  `credsd serve` as a login uid, or a path named by `serve --socket`.
- **Peer** — the process on the client end of a connection.
- **Peer identity** — what the daemon records about the peer when it accepts a connection: its
  uid, its pid, its executable path, and its login uid.
- **Caller root** — `<data dir>/callers/<uid>/`, the directory holding one uid's state. Its
  `owner` file holds the username the uid resolved to when the root was provisioned.
- **Caller decision** — the outcome of resolving a peer's uid against its caller root:
  authorized, denied for a named reason, or unresolved.
- **Approver** — a peer whose kernel-reported uid is 0 (`presence-gated-operations`
  Requirement 3.3).

## Relationship to `credential-retrieval-api`

`credential-retrieval-api` Part II already settles facts this spec relies on and does not restate:

- Requirement 9 AC 1, AC 2 and AC 4: JSON-RPC 2.0 is the protocol, HTTP is not a credsd API
  surface, and framing is one JSON object per line.
- Requirement 9 AC 5: there is no bearer token on the socket.
- Requirement 13: which methods the socket carrier exposes.
- Requirement 14: per-request re-identification of the caller. This spec records the identity the
  transport samples and when it samples it (Requirement 6); Requirement 14 owns the obligation to
  re-sample.

Where this spec and that one disagree, the disagreement is listed in `design.md` under Open
questions rather than resolved here.

## Requirements

### Requirement 1: Client and daemon find the same endpoint without sharing state

A client must reach the daemon that holds its uid's state, and must not be steered to another
endpoint by its working directory or by a file it cannot read.

#### Acceptance Criteria

1.1. THE daemon SHALL listen on exactly one endpoint for its lifetime.

1.2. WHEN the daemon binds its own endpoint, THE path SHALL be the path its `--socket` argument
     names if given, ELSE the private endpoint path for a login uid, ELSE the shared endpoint path
     for the `credsd` service account.

1.2a. No environment variable SHALL name the endpoint path the daemon listens on, in any mode:
     the daemon SHALL NOT read `CREDSD_SOCKET` or any other variable whose value is that path.
     Any process running as a uid can set the environment a daemon later starts with, so a path
     taken from it can be chosen by any of them. Resolving the home directory that the private
     endpoint path of 1.2 sits under is permitted; the path that results is still held to 1.2c.

1.2b. WHEN the daemon runs as a login uid, no `--socket` is given, and the private endpoint path
     cannot be resolved because the home directory is unknown, THE daemon SHALL refuse to start
     with a configuration error. It SHALL NOT fall back to the shared endpoint path.

1.2c. WHEN the daemon binds its own endpoint, at a path from any source, THE daemon SHALL refuse
     to start unless every ancestor of the path is owned by the daemon's own uid or by root, and
     is writable by no other uid. Ownership is the test, not current writability: an ancestor
     another uid owns can be made writable again by that uid after the check. This is the rule
     `only_root_can_replace` already applies to a root-owned path. It SHALL set the modes of Requirement 3.2 through the file descriptors it created, not
     by pathname, so that a component swapped after the check cannot redirect them.

1.3. A client SHALL dial, in order: `CREDSD_SOCKET` if set; the private endpoint path for its
     uid, if it can be resolved and a socket file exists there; the shared endpoint path. The
     `creds --socket` flag SHALL set `CREDSD_SOCKET` for the invocation. A client choosing which
     endpoint to dial is not the risk 1.2a closes: it chooses only for itself, and the shared
     endpoint path is not writable by any caller.

1.4. A blank `CREDSD_SOCKET` SHALL read as unset. A relative `CREDSD_SOCKET` SHALL be ignored
     with a warning, so that two processes with the same environment cannot resolve different
     files. A relative `--socket` SHALL make `serve` refuse to start.

1.5. Neither binary SHALL read the `socket_path` configuration key to choose an endpoint. The key
     is validated as an absolute path and has no other effect.

1.6. THE shared endpoint path SHALL be fixed and independent of the connecting uid. THE private
     endpoint path SHALL sit inside the owning user's data directory, never in a world-writable
     directory such as `/tmp`, so another uid cannot pre-create its parent.

1.7. Every client resolution SHALL log the chosen path and which rule chose it.

*Mechanism (Unix).* The endpoint is a filesystem path. The shared path is
`/var/run/credsd/credsd.sock` on macOS and `/run/credsd/credsd.sock` on Linux. The private path is
`~/Library/Application Support/credsd/credsd.sock` on macOS and
`$XDG_DATA_HOME/credsd/credsd.sock` (else `~/.local/share/credsd/credsd.sock`) on Linux. The
client's existence probe is a `stat` that the entry is a socket.

### Requirement 2: Who can connect follows the install shape

Reaching the endpoint is not a grant. A shared endpoint must admit every local account, because
the daemon serves every local uid and the operating system has no group that lists them. A
private endpoint must admit only its owner, because nothing provisioned it for anyone else.

#### Acceptance Criteria

2.1. THE shared endpoint SHALL be connectable by every local uid.

2.2. A private endpoint SHALL be connectable only by the uid that owns it, and by the
     superuser.

2.3. THE choice between 2.1 and 2.2 SHALL depend only on whether the endpoint is the shared
     endpoint path. Any other path, however named, SHALL get the private access rule.

2.4. Connecting SHALL NOT by itself authorize any request. Authorization is Requirement 5.

*Mechanism (Unix).* Mode bits. The shared endpoint is `0666` in a `0755` directory: systemd
`SocketMode=0666` with `SocketUser`/`SocketGroup=credsd`, and launchd `SockPathMode` 438. A
private endpoint is `0600` in a `0700` directory: launchd `SockPathMode` 384 for the macOS user
install, and `chmod` by the daemon on a manual `serve`. Root passes mode checks by kernel rule,
which is what admits the approver to a private endpoint.

### Requirement 3: The endpoint has one owner and one listener

A client must not be able to reach a stale listener or a second daemon at the same path, and a
platform with no safe local transport must not serve one.

#### Acceptance Criteria

3.1. WHEN a service manager provides an already-bound listener, THE daemon SHALL adopt it and
     SHALL NOT bind, remove or change the mode of the endpoint.

3.2. WHEN no listener is provided, THE daemon SHALL create the endpoint's parent directory if
     absent, set the parent's mode per Requirement 2, bind the endpoint, and set its mode per
     Requirement 2.

3.3. WHEN the daemon binds its own endpoint and a live daemon already answers at the path, THE
     daemon SHALL refuse to start.

3.4. WHEN the daemon binds its own endpoint and a file exists at the path that does not accept a
     connection, THE daemon SHALL remove it and bind.

3.5. THE daemon SHALL refuse to run as root. Under a system install it SHALL run as the `credsd`
     service account. WHEN `serve` is invoked as a system service (`--system`) and the `credsd`
     account does not exist, or exists and is not the daemon's uid, THE daemon SHALL refuse to
     start. A missing service account fails closed.

3.6. ON a platform without Unix domain sockets, `credsd serve` SHALL refuse to start. It SHALL
     NOT fall back to loopback TCP, which has no per-user boundary.

3.7. THE daemon SHALL serve until stopped. It SHALL NOT exit when idle.

*Mechanism (Unix).* Socket activation. On Linux, a systemd `.socket` unit with `ListenStream=`
the shared path and `RemoveOnStop=yes`, adopted through `LISTEN_FDS` / `LISTEN_PID`. On macOS, a
launchd `Sockets` entry keyed `Listener`, adopted through `launch_activate_socket`. A manual
`serve` inherits neither and binds itself. Stale detection is a trial `connect(2)`.

### Requirement 4: Peer identity comes from the kernel

The daemon must know which account a request comes from without trusting anything the client
says, and without a secret a client could leak or replay.

#### Acceptance Criteria

4.1. THE peer uid and pid SHALL be read from the kernel for the connection, never from the
     message stream.

4.2. THERE SHALL be no bearer token, password or other client-held secret on the endpoint
     (`credential-retrieval-api` Requirement 9 AC 5).

4.3. No request parameter SHALL be read as identity. A `claim` parameter is input to caller
     classification and to audit; it SHALL NOT change the uid a request is served for.

4.4. WHEN the kernel supplies no peer uid, THE connection SHALL be denied (Requirement 5.3), and
     every request on it SHALL fail as an unauthorized caller fails.

4.5. THE daemon SHALL also record the peer's executable path, resolved from its pid, and its
     login uid. Both SHALL be audit fields only and SHALL NOT be evidence for any decision.

*Mechanism (Unix).* Peer credentials on the connected socket: `SO_PEERCRED` on Linux;
`getpeereid` and `LOCAL_PEEREPID` on macOS. Login uid is the audit user id from `LOCAL_PEERTOKEN`
on macOS and `/proc/<pid>/loginuid` on Linux. Executable path is resolved from the pid by the
process-tree module.

### Requirement 5: The uid is the gate, by absence

A uid reaches state only if that state was provisioned for it, and only while the account the uid
names is still the account that provisioned it. A uid the daemon does not serve must not be able
to tell that apart from asking for something that does not exist.

#### Acceptance Criteria

5.1. A connection SHALL be authorized only WHEN the caller root for its uid has an `owner` file
     whose contents, trimmed, equal the username the uid resolves to at accept.

5.2. THE caller root path SHALL use the uid as its only variable component, never the username.

5.3. THE caller decision SHALL distinguish four denials and one non-decision, for the audit
     record: no caller root (`NoRoot`), no peer uid (`NoPeerCred`), owner mismatch, the uid has no
     passwd entry, and unresolved (the passwd lookup failed, or the `owner` file failed to read for
     a reason other than absence). All five SHALL fail closed.

5.4. A denied or unresolved connection SHALL NOT be closed at accept. It SHALL be served, so that
     each request receives a mapped JSON-RPC error rather than a reset that reads as a transport
     failure.

5.5. ON a denied or unresolved connection, every credential-addressed request SHALL fail with the
     one not-found error a missing credential gets (`credential-retrieval-api` Requirement 8
     AC 7). The response SHALL NOT disclose which denial applied. The deny reason SHALL go to the
     log.

5.6. THE following SHALL be the only departures from 5.5:
     - `system/health` SHALL answer every connection, authorized or not.
     - `credential/bootstrap` and `credential/import` SHALL provision the caller root for a
       `NoRoot` uid and proceed. No other denial is provisioned past.
     - An unfiltered `credential/list` from a `NoRoot` uid SHALL return an empty list. A filtered
       one SHALL produce the same outcome an authorized caller gets for that filter when it
       matches nothing: the not-found error for an `environment` filter, an empty list for a
       `tags` filter. Either way the response is the one a provisioned caller with no matching credential gets.
     - An approver SHALL need no caller root of its own for the methods `presence-gated-operations`
       gives it (Requirement 3.3 there).

5.7. A request SHALL act only on the caller root of a uid the transport recorded: the uid of its
     own connection, or, for an approver's decision on a pending operation, the uid recorded for
     the connection that requested that operation. No request SHALL name the caller root it acts
     on.

*Mechanism (Unix).* The uid from Requirement 4, a `getpwuid` lookup through NSS, and a single
read of `callers/<uid>/owner`. The data directory and `callers/` are owned by the daemon's
account, so no client uid can create or edit another uid's `owner` file.

### Requirement 6: Identity is sampled once per connection

Every request on a connection is attributed to the same peer identity, sampled when the
connection was accepted.

#### Acceptance Criteria

6.1. THE peer identity and the caller decision SHALL be sampled once, at accept, and reused for
     every request on that connection.

6.2. THE caller decision SHALL NOT change for the life of a connection, including after a request
     on that connection provisions the caller root.

6.3. THE transport SHALL pass the accept-time pid to caller classification and to the presence
     gate's records. Those consumers MAY re-read process facts for that pid per request; the pid
     itself SHALL NOT be re-sampled.

6.4. A client that needs a fresh caller decision SHALL open a new connection.

This criterion describes the transport's sampling. It does not satisfy `credential-retrieval-api`
Requirement 14, which requires re-sampling on every Material-returning request. See `design.md`,
Open questions.

### Requirement 7: The uid keys the daemon's per-caller state

Isolation between uids holds only if every piece of per-caller state is keyed by the uid the
transport recorded, never by a client-chosen name.

#### Acceptance Criteria

7.1. Per-caller configuration and the credential store SHALL be loaded from, and cached by, the
     authorized uid.

7.2. THE write lock that serializes a caller's bootstrap, login and mutation writes SHALL be held
     per uid, across all connections.

7.3. AT most one `credential/bootstrap` or `credential/login` SHALL be in flight per uid, across
     all connections. A second SHALL fail with `PROVIDER_UNAVAILABLE`.

7.4. A peer whose connection is denied or unresolved SHALL fail a bootstrap or login with the
     not-found error of 5.5, never with the busy error of 7.3, whatever the state of its uid's
     slot. THE caller decision SHALL be applied before the slot is claimed, except for the `NoRoot`
     provisioning of 5.6.

7.5. Paths the daemon reads and writes for a caller SHALL be under that uid's caller root, where
     the uid is chosen as 5.7 states.

### Requirement 8: Framing and limits

A peer must not be able to make the daemon buffer without bound, and a malformed message must
end that peer's connection without affecting any other.

#### Acceptance Criteria

8.1. A message SHALL be one compact JSON object followed by `\n`. A trailing `\r` before the
     `\n` SHALL be accepted on decode. THE daemon SHALL also decode a final line that ends at the
     peer's end of stream without `\n`, with or without a trailing `\r`. Clients SHALL always send
     the terminator; the daemon's tolerance is for robustness, and the client's stricter reading
     of responses (10.2) is unchanged.

8.2. A line longer than 1 MiB (1,048,576 bytes, terminator included) SHALL be refused as a parse
     error. THE daemon SHALL stop reading a line once it passes that length.

8.3. A top-level JSON array SHALL be refused with `-32602` (`credential-retrieval-api` Open
     Decision 3). JSON that does not parse SHALL be `-32700`; JSON that parses but is not a valid
     request SHALL be `-32600`.

8.4. WHEN a line cannot be decoded as a request, THE daemon SHALL send one error response with
     `id: null` and close the connection.

8.5. Requests on one connection SHALL be handled and answered in order, except that
     `credential/bootstrap` and `credential/login` run concurrently with later requests on the
     same connection, and stream notifications before their final response. At most one of the
     two SHALL be in flight per connection.

8.6. THE daemon SHALL hold at most 128 open connections across all peers. At the cap it SHALL
     stop accepting until a connection closes. There SHALL be no per-uid connection cap and no
     idle timeout.

8.7. A failed `accept` SHALL NOT stop the daemon or affect open connections. THE daemon SHALL
     pause before accepting again.

8.8. WHEN a connection closes, THE daemon SHALL abort any bootstrap or login that connection
     started and release its per-uid slot.

8.9. `credential/bootstrap/respond` SHALL be accepted as a client-to-daemon notification (no
     `id`) and routed to the connection's in-flight bootstrap. It SHALL produce no response.

### Requirement 9: The socket is one carrier with an explicit surface

A method reaches the socket only because the exposure table says so, never because the dispatcher
happens to serve it.

#### Acceptance Criteria

9.1. Every request read from the socket SHALL be dispatched as carrier `Uds`. This includes the
     methods the transport handles itself to stream or route them (`credential/bootstrap`,
     `credential/login`, `credential/bootstrap/respond`): THE transport SHALL consult the exposure
     table for them before handling them, so that their exposure rows gate them like any other.

9.2. A method the exposure table does not expose on `Uds` SHALL fail with `-32601`, never a
     permission error (`credential-retrieval-api` Requirement 13 AC 5).

9.3. THE exposure table SHALL be an exhaustive match over every method and carrier, so a method
     added without an exposure row does not compile.

### Requirement 10: Clients tell an unreachable daemon apart from a refusal

A user must be told to start the daemon only when no daemon answered, and must see a reachable
daemon's refusal as the daemon worded it.

#### Acceptance Criteria

10.1. A one-shot client call SHALL open one connection, send one request with `id` 1, read one
      response line, and close.

10.2. IN `creds` (the `rpc::uds` call path), a failure to connect, a failed write, a failed read,
      or a response line without its terminating `\n` SHALL be reported as the daemon being
      unreachable, naming the endpoint and the cause. 10.3 applies to the same path.

10.2a. IN `credsd-client`, the same four failures SHALL be reported as transport errors, distinct
      from a daemon-returned error (10.4) and from a decode failure. A response without its
      terminator SHALL NOT be reported as exceeding the size limit unless it does (10.7). The
      wording of the crate's errors is its own API and is not set here.

10.3. THE unreachable report SHALL advise starting the daemon only WHEN the cause is that the
      endpoint does not exist or refused the connection. Any other cause SHALL advise checking
      that the daemon runs and that this user can reach the endpoint.

10.4. A JSON-RPC error the daemon returned SHALL NOT be reported as unreachable. It SHALL map onto
      the client error taxonomy, carrying the daemon's message unchanged.

10.5. A blocking client call SHALL be bounded by a 10-second deadline, after which it is reported
      as unreachable.

10.6. An interactive call (`credential/bootstrap`, `credential/login`) SHALL keep its connection
      open, read notifications until a response with an `id` arrives, and write
      `credential/bootstrap/respond` notifications on the same connection.

10.7. THE `credsd-client` crate's credential fetch SHALL bound the response it reads to 1 MiB and
      report a longer response as a decode failure.

## Non-Goals

- **Caller classification.** Walking a peer's ancestry and deciding whether it is an agent belongs
  to `server/classify.rs` and `server/process_tree.rs`. This spec hands them the accept-time pid
  and stops.
- **Windows.** The named-pipe transport is `windows-named-pipe-transport`'s. This spec names what a
  non-Unix transport must supply (`design.md`, Platform considerations) and nothing more.
- **The OAuth loopback callback listener.** Sign-in binds an ephemeral `127.0.0.1` TCP port
  (`providers/oauth/callback.rs`) to receive an authorization-code redirect. It is not an API
  carrier, it serves no JSON-RPC, and none of this spec applies to it.
- **Method semantics and authorization beyond the uid.** What each method does, presence gating,
  drift refusals and scoping are their own specs'.
- **Re-sampling per request.** Owned by `credential-retrieval-api` Requirement 14.
- **Run-time tooling.** Any HTTP or model-facing carrier is run-time tooling's
  (`credential-retrieval-api` Requirement 9 AC 2, Requirement 13).

## Platform considerations

See `design.md`, Platform considerations: which guarantees rest on Unix-only mechanisms, which of
those are one-way doors, and what a non-Unix transport must supply in their place.
