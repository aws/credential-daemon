---
status: draft
created: 2026-12-01
---

# Requirements: same-identity replace for AWS sources

**Depends on:** `aws-login-identity` (Requirements 1, 2, 3 and 5, generalized here, except that
Requirement 1.2 here replaces its Requirement 1.2),
`presence-gated-operations` (Requirement 1.7), `scoped-credentials` (Requirements 1.5 and 2.8).

## Introduction

Replacing an existing credential through `credential/bootstrap` needs presence, because the
replacement could hand out a different account's authority to every consumer that reads the
credential. For `aws-login`, credsd records who signed in and lets the same Principal replace the
credential without approval (`aws-login-identity`). Every other AWS source asks for approval on every
replace, even when the new material belongs to the same Principal, as with routine access key
rotation or certificate renewal.

This spec applies the `aws-login` rule to `aws-iam-user` and `aws-roles-anywhere`, which name their
Principal from STS. A replace with unchanged settings by
the Principal on record needs no approval. Anything else needs approval.

## Glossary

- **AWS_Source**: one of `aws-iam-user`, `aws-roles-anywhere`.
- **Principal**, **Identity_Record**: as defined in `aws-login-identity`.
- **New_Material**: what a bootstrap would install: an access key pair (`aws-iam-user`), or a
  certificate and private key (`aws-roles-anywhere`).
- **Signable_Key_ID**: an access key ID that is non-empty and whose every byte is ASCII graphic
  (`0x21`-`0x7E`). `AKIAIOSFODNN7EXAMPLE` is one. `""`, `AKIA X` (space, `0x20`), `AKIA\u001bX`
  (ESC, `0x1B`), `AKIA\u007fX` (DEL, `0x7F`) and `AKIA\u00e9` (a non-ASCII byte) are not.

## Requirement 1: Record the Principal

1.1. WHEN `credential/bootstrap` or `credential/import` stores an AWS_Source credential, THEN the
     system SHALL obtain AWS credentials from the New_Material, call `sts:GetCallerIdentity` with
     them before anything is persisted, and derive the Principal by `aws-login-identity`
     Requirement 1.1.
1.2. WHEN the system cannot obtain AWS credentials from the New_Material, `sts:GetCallerIdentity`
     fails or times out, it returns an ARN `aws-login-identity` Requirement 1.1 does not parse, or
     the Identity_Record cannot be written beside the New_Material, THEN the New_Material SHALL
     have no Principal and the system SHALL store the credential without an Identity_Record. The
     lookup's outcome SHALL NOT make the store fail.
1.3. The Identity_Record SHALL be kept, protected, and removed as `aws-login-identity`
     Requirements 1.3, 1.4 and 5 state.
1.4. WHEN an authorized caller's `credential/bootstrap` with an `aws-iam-user` provider, or its
     `credential/import` (with or without `dry_run`), names an `access_key_id` that is not a
     Signable_Key_ID, THEN the request SHALL be refused before any presence challenge, and before
     any provider runs or any request is signed or sent.
     a. A bootstrap SHALL fail as invalid params (`-32602`) when its params are decoded, before any
        config or keystore is read.
     b. An import SHALL skip that profile (`client-storage-delegation` Requirement 2.4): its outcome
        is skipped, or would-skip under `dry_run`, with a reason, so the client continues with the
        next profile.
     c. The message or skip reason SHALL name the field `access_key_id` and SHALL NOT contain its
        value.
     d. The request SHALL write no credential entry, key file, session or Identity_Record for it.
     e. Example: a bootstrap whose `access_key_id` is `AKIA\u001bX` fails with `-32602` and the
        message `access_key_id: must be non-empty printable ASCII with no spaces`. An import of the
        same key skips its profile with that text as the reason.
1.5. WHEN `aws-iam-user` renewal, or a `credential/login` that presents an MFA code, reads a stored
     access key ID that is not a Signable_Key_ID, THEN it SHALL fail before any request is signed
     or sent.
     a. The message SHALL name the credential and the field `access_key_id`, SHALL NOT contain the
        key ID, and SHALL name `creds bootstrap --credential <name>` as the remedy.
     b. The stored key pair SHALL stay unchanged, and no session SHALL be persisted.
     c. A `credential/get` of a credential with no `mfa_serial` and no unexpired cached session,
        and a `credential/login`, SHALL fail as `CONFIG_INVALID`. A `credential/get` with an
        unexpired cached session SHALL be served from it. A credential with an `mfa_serial` renews
        only through `credential/login`, so its `credential/get` reads no key and answers that
        re-authentication is required.
     d. Example: a credential `work` whose stored key ID is `AKIA X` fails renewal with
        `stored access_key_id for credential 'work' cannot be signed. Re-run 'creds bootstrap
        --credential work'.`
1.6. WHEN the session an `aws-roles-anywhere` store obtains from its endpoint carries an access key
     ID that is not a Signable_Key_ID, THEN the system SHALL NOT call `sts:GetCallerIdentity` with
     it, and the New_Material SHALL have no Principal (Requirement 1.2).
     a. Example: a session whose key ID is `ASIA\nX` stores the credential with no
        Identity_Record, and its next replace is gated (Requirement 2.4).

## Requirement 2: The same Principal replaces without approval

2.1. A bootstrap is under the **same provider source** WHEN the existing credential is the same
     AWS_Source type and every setting the bootstrap names or keeps equals the stored one. For
     `aws-iam-user` these are `region`, `duration_seconds`, `mfa_serial` and `identity_type`. For
     `aws-roles-anywhere` they are every field of the stored source.
     `boundary_policy` and `identity_type` are compared as `aws-login-identity` Requirement 2.1
     compares them. A setting the bootstrap leaves out SHALL mean none, not the stored value, so
     leaving out a stored `mfa_serial` is a different provider source and the replace stays gated.
     The two exceptions keep the stored value when left out: `boundary_policy`
     (`scoped-credentials` Requirement 2.8) and `identity_type` (`aws-login-identity`
     Requirement 2.1).
2.2. WHEN `credential/bootstrap` would replace an existing AWS_Source credential under the same
     provider source AND the Principal of the New_Material equals the Identity_Record's, THEN the
     system SHALL replace the credential's sealed material without a presence challenge.
2.3. Principal equality SHALL follow `aws-login-identity` Requirement 2.3: the partition, the
     account, and the IAM user or role, never the session. For `aws-roles-anywhere`, a certificate
     that obtains the same account and role is the same Principal, whichever device it was issued
     to.
2.4. Every other replace of an AWS_Source credential SHALL stay gated: a different Principal, no
     Identity_Record, a record that will not open, New_Material with no Principal
     (Requirement 1.2), or a different provider source. The challenge and the approval SHALL follow
     `aws-login-identity` Requirements 3.2 to 3.5.
2.4a. New_Material with no Principal SHALL be treated as a different Principal and nothing worse:
     the bootstrap SHALL NOT fail because of it, and one approval of its challenge SHALL let the
     re-run replace. That approval SHALL be bound to the request, whose digest covers the
     New_Material, and to no Principal. WHEN the re-run's New_Material has a Principal, THEN the
     re-run SHALL be decided afresh by Requirements 2.2 and 2.4: the Principal on record replaces
     without approval, and any other Principal SHALL be challenged as `aws-login-identity`
     Requirement 3.3 challenges a Principal change.
2.4b. An AWS_Source credential with no Identity_Record SHALL have its replace gated
     (Requirement 2.4), because a record that was never written cannot be told from one that was
     deleted (`aws-login-identity` Requirement 5.3). Every AWS_Source credential stored while
     credsd recorded no Principal for its source has none. Under the same provider source the
     decision needs the New_Material's Principal, so the challenge SHALL be raised at commit, after
     the lookup, rather than before the provider runs, and its remediation SHALL say that no
     identity is on record. The approved re-run records the Principal (Requirement 2.6), so later
     replaces by it need no approval.
2.5. The decision SHALL be taken as `aws-login-identity` Requirements 2.5 and 2.6 state.
2.6. An approved replace SHALL record the New_Material's Principal, or no Identity_Record if
     Requirement 1.2 applies, and SHALL leave no Identity_Record of the previous Principal.

## Requirement 3: Compatibility

3.1. A replace of an AWS_Source credential SHALL need approval only when Requirement 2.4 gates
     it. A gated replace under the same provider source is challenged at commit, after the lookup,
     with the remediation Requirements 2.4a and 2.4b name. Any other gated replace is challenged
     before the provider runs, as `presence-gated-operations` Requirement 1.7 states.
3.2. An AWS_Source credential with no Identity_Record SHALL keep working for every operation
     except an ungated replace.

## Non-Goals

- `credential/login`. It keeps its existing behavior for every AWS_Source; `aws-login-identity`
  Requirement 3.6 stays specific to `aws-login`.
- Sources with no AWS Principal: `jwt`, `static-secret` and `oauth` replaces stay gated. Design
  Decision 6 notes how the rule could extend to a source whose material names a subject.
- `aws-web-identity`. Every replace of it stays gated until its settings comparison and its
  session lookup during bootstrap get their own review.
- `aws-idc-sso`, whose account and role are settings, so `credential-retrieval-api` Requirement 17
  already settles its re-authentication.
- Recording a Principal for a credential that was stored without one, except by a later replace.
- Naming a credential from its Principal (`aws-login-identity` Requirement 4).
