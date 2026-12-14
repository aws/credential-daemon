---
status: draft
created: 2026-12-01
---

# Design: same-identity replace for AWS sources

## Decision 1: one rule, every AWS source

The rule is `aws-login-identity`'s: a replace with unchanged settings by the Principal on record is
ungated, anything else is gated. Each AWS_Source applies it unchanged, so a reader learns one rule
instead of one per source, and a client sees the same challenge text and the same approval binding
whichever source it rotates.

Considered and rejected: treating `aws-roles-anywhere` like `aws-idc-sso`, ungated on equal
settings alone. It names its role ARN as a setting, so equal settings already imply the same
Principal, and the record never disagrees with the settings. That works, but it makes a third
variant of the rule. The extra STS call is the price of one rule. It also means a
`credential/login` cannot leave the record stale: the role it assumes is fixed by the settings.

For `aws-roles-anywhere` the Principal is the account and role. A certificate from another device
that maps to the same account and role is the same Principal and replaces without approval: anyone
holding such a certificate can already obtain that role, so the rule grants nothing new.

`aws-web-identity` is left out (Non-Goals). Its settings comparison and its session lookup during
bootstrap need their own review before a replace of it is exempted.

## Decision 2: where the Principal comes from

| Source | AWS credentials for `GetCallerIdentity` |
|---|---|
| `aws-iam-user` | the new access key pair, signed directly. No `GetSessionToken` and no MFA code |
| `aws-roles-anywhere` | the session `CreateSession` returns for the new certificate |

`GetCallerIdentity` needs no IAM permission, so a key whose policies deny everything else, or
require MFA, still names its Principal. The call uses the credential's region and the same STS
client every other STS call in credsd uses.

## Decision 3: a failed lookup stores, it does not fail

`aws-login-identity` Requirement 1.2 fails an `aws-login` sign-in when the Principal cannot be read.
An AWS_Source store does not fail (Requirement 1.2): an `aws-iam-user` or `aws-roles-anywhere`
bootstrap stores its material without reaching AWS, and a failed lookup does not stop the store.
The credential is stored with no Identity_Record, which gates its next replace (Requirement 2.4).
Only the ungated replace is lost for that one credential until an approved replace records a
Principal (Requirement 2.6).

An offline store waits for the lookup to time out, and an `aws-roles-anywhere` store also makes the
`CreateSession` call that obtains the session to look up. The bounds are the existing ones, not new
ones: the lookup uses `caller_arn`, the STS client `aws-login` names its Principal with (10 s to
connect, 30 s to read, 30 s in all, the SDK's retries counted inside), and `CreateSession` uses
the Roles Anywhere client (30 s to connect, 60 s in all). A network with no route fails both at
once. One that drops packets silently is the worst case: up to 30 s for `aws-iam-user`, and up
to 90 s for `aws-roles-anywhere`. An `aws-roles-anywhere` bootstrap that also sets a boundary
calls `CreateSession` again for the boundary trial (`scoped-credentials` Requirement 3.5), so its
worst case is about 180 s. Reusing the first session for the trial would change the trial's code
for a case that already needs a bad network. Offline, a replace that is then gated pays that wait
twice: once for the challenge and again on its approved re-run. That is accepted rather
than given shorter bounds of its own, which would be a second set of numbers to keep in step for a
case that needs both a bad network and a gated replace. A replace gated because the lookup failed
has no New_Material Principal to compare, so its challenge says the new credential's identity could
not be confirmed rather than naming two Principals.

## Decision 4: where the decision is taken

The same place as `aws-login`'s: at commit, under the per-caller write lock, against the
`credentials.toml` bytes the write check verified (`aws-login-identity` Decision 3a). The functions
that decide it gain the two sources:

- `requested_source` builds each AWS_Source's requested config, so the entry check sees a
  same-source replace and defers it to commit instead of gating it up front.
- `same_provider_source` compares each AWS_Source's stored and requested settings (Requirement 2.1).
  Comparing whole configs, as `aws-idc-sso` does, means a setting added to a source joins the gate
  rather than being silently exempt.
- `gate_binds_a_principal` returns true for each AWS_Source.

A same-source replace that the commit gates (no Identity_Record, or no Principal for the
New_Material) has skipped the entry gate, so its approval is spent at commit on the re-run. With no
Identity_Record, which is where a credential stored while its source recorded no Principal starts,
the remediation says no identity is on record rather than naming a different one
(Requirement 2.4b).

Install replaces the credential's whole directory with the staging directory, so the old
Identity_Record goes with the old material. A replace whose New_Material has no Principal stages
no record, so none survives it (Requirement 2.6).

A failed lookup is a mismatch and nothing worse. Every way it can fail (no session, an STS error
or timeout, an ARN that does not parse, a record that will not seal into the staging directory,
which happens before the commit decides) leaves the New_Material with no Principal, so the replace
takes the same challenge as any gated replace, and one approval lets the re-run replace. The
bootstrap never fails because of it.

`credential/import` never replaces an entry, so Requirement 2 never applies to it. It records a
Principal (Requirement 1.1) so that a key imported once rotates without approval afterwards. When it
records none, it removes any Identity_Record left in the credential's directory, so a stale record
cannot exempt a later replace.

An access key ID rides in the `Authorization` header of every request it signs, and the SDK signer
panics on a byte a header value cannot carry. So every path that signs with an access key ID checks
it is a Signable_Key_ID first, and each check sits where the ID enters:

| Path | Where the ID comes from | Check | Requirement |
|---|---|---|---|
| `credential/bootstrap`, `aws-iam-user` | the request | at params decode | 1.4 |
| `credential/import` | the request | when the profile is decided, as a skip | 1.4 |
| `aws-iam-user` renewal, MFA `credential/login` | the stored key pair | before the `GetSessionToken` signer is built | 1.5 |
| `aws-roles-anywhere` lookup | the session from a caller-chosen endpoint | before `GetCallerIdentity` is signed | 1.6 |

A refusal at decode costs one error and leaves nothing to undo. That holds for a bootstrap, which is
one credential. An import is one call per profile in a client loop, and an error ends the loop, so
one bad profile would stop the rest. An import skips it instead, as it skips every other defect in
one profile.

The stored-key check covers a key pair the decode check never saw, such as a hand-edited one. Its
fault is in what the daemon stored, no retry clears it, and only a re-bootstrap does. So it fails as
`CONFIG_INVALID`, the code for a stored setting the daemon refuses to act on, and not as
`PROVIDER_UNAVAILABLE`, which invites a retry, or `INTERNAL`, which reads as a daemon fault. The key
pair is sealed rather than in `credentials.toml`, but it is still the credential's stored setting.

A Roles Anywhere session's ID is a lookup failure rather than a request error: the caller named an
endpoint, not the ID, and Requirement 1.2 does not let the lookup fail the store.

## Decision 5: storage

`identity.enc`, exactly as `aws-login-identity` Decision 2 defines it.

## Decision 6: other sources are out of scope, not excluded by the rule

The rule needs only a stable answer to "who does this material belong to". AWS gives it as the
account and the IAM user or role. Other sources could give it too, each with its own spec and
review before any replace of it is ungated:

- A token from an OAuth or OIDC flow names its subject in the `sub` claim. `sub` is unique only
  within its issuer, so the Principal would be the `iss` and `sub` pair.
- `aws-web-identity` would combine that pair with the role the token assumes.
- `static-secret` material names nobody, so its replaces stay gated under any extension.

## File changes

| File | Change |
|---|---|
| `crates/credsd-core/src/providers/aws_login.rs` | `principal_of` names the Principal for a set of AWS credentials, and none for a key ID that is not a Signable_Key_ID (Requirement 1.6); `seal_identity` writes the Identity_Record. Both are shared with `aws-login` |
| `crates/credsd-core/src/config/mod.rs` | the two sources' configs compare by value |
| `crates/credsd-daemon/src/server/bootstrap.rs` | `requested_source`, `same_provider_source` and `gate_binds_a_principal` gain the two sources; bootstrap reads the staged material's Principal before commit; import records it; the commit spends a same-source approval |
| `crates/credsd-core/src/rpc/methods.rs` | `signable_key_id` defines Signable_Key_ID; bootstrap's `aws-iam-user` params refuse any other `access_key_id` at decode (Requirement 1.4) |
| `crates/credsd-core/src/import.rs` | `decide` skips a profile whose `access_key_id` is not a Signable_Key_ID (Requirement 1.4) |
| `crates/credsd-core/src/providers/iam_user.rs` | renewal and MFA login refuse a stored key ID that is not a Signable_Key_ID before signing (Requirement 1.5) |
| `crates/credsd-core/src/error.rs`, `crates/credsd-daemon/src/credential_store.rs` | a provider's refusal of a stored setting reaches `credential/get` and `credential/login` as `CONFIG_INVALID` (Requirement 1.5) |
| `crates/credsd-daemon/src/server/dispatch.rs` | one STS endpoint setting for the lookup and the boundary trial, set only by tests; a provider's refusal of a stored setting answers `CONFIG_INVALID` (Requirement 1.5) |
| `crates/credsd-daemon/src/credential_store.rs` | the store takes that endpoint for the boundary trial |
| `crates/credsd-daemon/src/server/e2e.rs` | tests for the replace rule over the socket |
| `docs/reference/api.md`, `commands.md` | the replace rule for every AWS source |
| `docs/reference/configuration.md` | `identity.enc` in the sealed files of `aws-iam-user` and `aws-roles-anywhere` |
| `docs/specs/presence-gated-operations/requirements.md` | 1.7: the `credential/bootstrap` row names the new exemption |
| `docs/specs/aws-login-identity/requirements.md` | the non-goal for other providers points here |
| `docs/specs/client-storage-delegation/requirements.md` | 2.4: an `access_key_id` that is not a Signable_Key_ID is a skip |
| `docs/specs/scoped-credentials/requirements.md`, `docs/specs/credential-retrieval-api/design.md` | name this spec where they named only `aws-login` |

## Correctness Properties

1. **Bootstrap decodes exactly the Signable_Key_IDs.** For any string, bootstrap's `aws-iam-user`
   params decode it unchanged as `access_key_id` when it is a Signable_Key_ID, and refuse it
   otherwise with a message that holds `access_key_id` (Requirement 1.4).
2. **A refused key touches nothing.** For any `access_key_id` that is not a Signable_Key_ID, a
   `credential/bootstrap` over the socket fails with `-32602`, and a `credential/import` skips that
   profile and still imports the next. The message or reason does not contain the ID, no STS or
   Roles Anywhere request arrives for it, and nothing is written for it: no entry in
   `credentials.toml`, nothing in the keystore, no credential directory (Requirement 1.4).
3. **A stored unsignable key never signs.** For any stored key ID that is not a Signable_Key_ID,
   `credential/get` without `mfa_serial` and MFA `credential/login` fail as `CONFIG_INVALID`, the
   message names `access_key_id` and the remedy and does not contain the ID, and no request
   reaches STS (Requirement 1.5).
4. **An unsignable session names no Principal.** For any session key ID that is not a
   Signable_Key_ID, `principal_of` returns none and no request reaches STS (Requirement 1.6).

Each property's inputs are every ASCII byte in a key ID, a non-ASCII byte, the empty string, and
arbitrary strings, beside real-shaped `AKIA` and `ASIA` IDs that must pass.
