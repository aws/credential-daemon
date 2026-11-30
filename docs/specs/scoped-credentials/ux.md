# User Experience: Scoped Credentials

Companion to `requirements.md` and `design.md`. This document shows what a user sees. The
requirements say what must hold; the design says why and how.

## The two levels

```
role permissions
  ∩ boundary policy     set once per credential: creds boundary set
  ∩ requested scope     sent with one fetch:      creds get --policy
  = what the session can do
```

Each level is one `sts:GetScopedCredentials` call. Either can be left out. Neither can add a
permission.

## Giving a policy

Every command that takes a policy accepts it three ways, as the AWS CLI does:

| Form | Read as |
|---|---|
| `'{"Version":"2012-10-17",...}'` | inline JSON |
| `file://ro.json` | the file's text; a relative path is relative to the current directory |
| `fileb://ro.json` | the file's bytes, unchanged |

`creds` reads the file and sends its text, unparsed. The daemon never opens a path, and every
check on the policy, and every message about one, is the daemon's. In a
`credential_process` line, use an absolute path, because the AWS CLI or SDK that runs it chooses
the working directory.

## Flow A — add a boundary to an existing credential

No approval: adding a boundary can only remove permissions.

```
$ creds boundary set --credential agent-ro --policy file://ro.json
✓ Boundary set for 'agent-ro'  sha256:9f2c4e1b7a0d3c58
  verified with AWS: sts:GetScopedCredentials accepted the policy

Sessions served for 'agent-ro' from now on are narrowed by this policy.
Sessions already served keep their permissions until they expire,
or until the role's active sessions are revoked in IAM.
```

When the boundary does not itself allow `sts:GetScopedCredentials`, it is stored, with a
warning, because nothing on top of it can narrow further:

```
$ creds boundary set --credential agent-ro --policy file://s3-only.json
✓ Boundary set for 'agent-ro'  sha256:5be0c2a9d14f7e63
  verified with AWS: sts:GetScopedCredentials accepted the policy
  ! this boundary does not allow sts:GetScopedCredentials, so `creds get --policy` on
    'agent-ro' will be refused, and so will any narrowing a consumer adds.
    To allow both, add "sts:GetScopedCredentials" to an Allow statement.
```

When the credential is signed out, there is no session to verify with:

```
$ creds boundary set --credential agent-ro --policy file://ro.json
✓ Boundary set for 'agent-ro'  sha256:9f2c4e1b7a0d3c58
  not verified with AWS: 'agent-ro' is signed out. The policy is checked on the next fetch.
```

## Flow B — set the boundary at bootstrap

The credential is never served without its boundary, not even for a moment after sign-in.

```
$ creds bootstrap aws-idc-sso --name agent-ro --identity-type agent \
    --start-url https://example.awsapps.com/start --sso-region us-west-2 \
    --account-id 123456789012 --role-name Developer \
    --boundary-policy file://ro.json
…sign-in…
✓ Bootstrapped 'agent-ro'
  boundary  sha256:9f2c4e1b7a0d3c58 (verified with AWS)
```

The policy is checked twice. Its document is checked before the sign-in starts, so a bad file
costs no browser flow:

```
$ creds bootstrap aws-idc-sso --name agent-ro … --boundary-policy file://ro.json
error: policy for 'agent-ro' repeats the key "Effect" in Statement[0]
       a policy may name each key once. No sign-in was started.
```

It is tried with AWS after the sign-in, the first moment there is a session to try it on. When
AWS refuses it, nothing is stored, and the bootstrap is run again once the cause is fixed:

```
$ creds bootstrap aws-idc-sso --name agent-ro … --boundary-policy file://ro.json
…sign-in…
error: boundary for 'agent-ro' refused by AWS (AccessDenied): arn:aws:sts::123456789012:assumed-role/Developer/alice
       is not allowed sts:GetScopedCredentials
       Nothing was stored. Allow sts:GetScopedCredentials for that role, then run the bootstrap again.
```

When the boundary is accepted but does not itself allow further narrowing, the credential is
stored with the same warning as Flow A:

```
✓ Bootstrapped 'agent-ro'
  boundary  sha256:5be0c2a9d14f7e63 (verified with AWS)
  ! this boundary does not allow sts:GetScopedCredentials, so `creds get --policy` on
    'agent-ro' will be refused, and so will any narrowing a consumer adds.
```

## Flow C — show the boundary

```
$ creds boundary show --credential agent-ro
Boundary for 'agent-ro'  sha256:9f2c4e1b7a0d3c58
{
  "Statement": [
    {
      "Action": ["s3:GetObject", "s3:ListBucket"],
      "Effect": "Allow",
      "Resource": ["arn:aws:s3:::build-artifacts", "arn:aws:s3:::build-artifacts/*"]
    }
  ],
  "Version": "2012-10-17"
}

$ creds boundary show --credential work
'work' has no boundary. Sessions carry every permission of its role.
```

Keys are shown in sorted order, because that is the form the daemon stores and sends.

## Flow D — replace the boundary (approval required)

The daemon cannot tell whether the new policy is narrower, so a replacement needs Touch ID or
`sudo`, as every gated operation does (`presence-gated-operations` ux.md).

```
$ creds boundary set --credential agent-ro --policy file://ro-and-logs.json

Approval required: replace the boundary of credential 'agent-ro'

  current  sha256:9f2c4e1b7a0d3c58
  new      sha256:41d07a6e93b2f0c1
  {
    "Statement": [
      { "Action": ["s3:GetObject", "s3:ListBucket"], "Effect": "Allow",
        "Resource": ["arn:aws:s3:::build-artifacts", "arn:aws:s3:::build-artifacts/*"] },
      { "Action": "logs:GetLogEvents", "Effect": "Allow", "Resource": "*" }
    ],
    "Version": "2012-10-17"
  }

Touch ID to approve, or Ctrl-C to leave it pending.
✓ Boundary replaced for 'agent-ro'  sha256:41d07a6e93b2f0c1  [presence signature]

Sessions already served keep their permissions until they expire,
or until the role's active sessions are revoked in IAM.
```

Without an enrolled presence key:

```
Approval required: replace the boundary of credential 'agent-ro'
…
Pending request req-3c81f2 (expires in 15m).
Approve from a privileged session:

  sudo creds request approve req-3c81f2

Or withdraw it: creds request withdraw req-3c81f2

error: configuration error: not applied yet: it takes effect when request req-3c81f2 is approved
```

The new policy is verified with AWS before the request is raised. A policy AWS refuses is never
put in front of an approver (see Flow G).

## Flow E — remove the boundary (approval required)

```
$ creds boundary unset --credential agent-ro

Approval required: remove the boundary of credential 'agent-ro'

  current  sha256:41d07a6e93b2f0c1
  {
    "Statement": [
      { "Action": ["s3:GetObject", "s3:ListBucket"], "Effect": "Allow",
        "Resource": ["arn:aws:s3:::build-artifacts", "arn:aws:s3:::build-artifacts/*"] },
      { "Action": "logs:GetLogEvents", "Effect": "Allow", "Resource": "*" }
    ],
    "Version": "2012-10-17"
  }
  After removal, sessions served for 'agent-ro' carry every permission of role
  Developer in 123456789012.

Pending request req-77ae10 (expires in 15m).
Approve from a privileged session:

  sudo creds request approve req-77ae10
```

```
$ sudo creds request approve req-77ae10

Request req-77ae10 — remove the boundary of credential 'agent-ro'
Raised by uid 501 (alice), pid 51230, /usr/local/bin/creds, at 2026-11-23T17:02:44Z
  current boundary  sha256:41d07a6e93b2f0c1
  {
    "Statement": [
      { "Action": ["s3:GetObject", "s3:ListBucket"], "Effect": "Allow",
        "Resource": ["arn:aws:s3:::build-artifacts", "arn:aws:s3:::build-artifacts/*"] },
      { "Action": "logs:GetLogEvents", "Effect": "Allow", "Resource": "*" }
    ],
    "Version": "2012-10-17"
  }
  request digest    sha256:d81e0f3a5c27b964
After removal, sessions served for 'agent-ro' carry every permission of role
Developer in 123456789012.

Approve? [y/N] y
✓ Boundary removed for 'agent-ro'  [privileged approval]

Sessions already served keep their permissions until they expire,
or until the role's active sessions are revoked in IAM.
```

The approver sees what the requester saw. The request digest is the digest of the recorded
operation (`docs/presence.md`), not of a policy.

Removing a boundary that is not there changes nothing and needs no approval:

```
$ creds boundary unset --credential work
'work' has no boundary. Nothing to remove.
```

## Flow F — narrow one fetch

```
$ creds get --credential agent-ro --policy file://list-only.json --format credential-process
{"Version":1,"AccessKeyId":"ASIA…","SecretAccessKey":"…","SessionToken":"…","Expiration":"2026-11-23T18:00:00Z"}
```

The session is minted for this fetch alone. It carries the boundary and this policy: two layers,
leaving one for whatever receives it.

In an AWS config profile:

```ini
[profile agent-list]
credential_process = creds get --credential agent-ro --policy file:///Users/alice/policies/list-only.json --format credential-process
```

From a JSON-RPC client, `scope` is the policy's text, as a string, the way STS's own `Policy`
parameter takes it:

```
→ {"jsonrpc":"2.0","id":7,"method":"credential/get","params":{"credential":"agent-ro","scope":"{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"s3:ListBucket\",\"Resource\":\"arn:aws:s3:::build-artifacts\"}]}"}}
← {"jsonrpc":"2.0","id":7,"result":{"credential":"agent-ro","material":{"type":"session_credentials",…},"expires_at":"2026-11-23T18:00:00Z","provenance":"minted_for_request"}}
```

## Flow G — failures

Every failure below serves nothing. No fetch falls back to a broader session.

### The principal may not call `sts:GetScopedCredentials`

At set time, the trial layer finds it, and nothing is stored:

```
$ creds boundary set --credential agent-ro --policy file://ro.json
error: boundary for 'agent-ro' refused by AWS (AccessDenied): arn:aws:sts::123456789012:assumed-role/Developer/alice
       is not allowed sts:GetScopedCredentials
       allow sts:GetScopedCredentials for that role, then set the boundary again
```

At fetch time, for example after an administrator changed the role's policy:

```
$ creds get --credential agent-ro --format credential-process
error: cannot narrow 'agent-ro' to its boundary sha256:9f2c4e1b7a0d3c58: AWS refused
       sts:GetScopedCredentials (AccessDenied) for arn:aws:sts::123456789012:assumed-role/Developer/alice.
       No credentials were served: 'agent-ro' is never served without its boundary.
       allow sts:GetScopedCredentials for that role, or remove the boundary:
       creds boundary unset --credential agent-ro
```

For a requested scope, the message names the request's policy, and the remedy is not to remove
anything:

```
$ creds get --credential work --policy file://list-only.json
error: cannot narrow 'work' to the requested scope sha256:c0a917e25b6d4f03: AWS refused
       sts:GetScopedCredentials (AccessDenied) for arn:aws:sts::123456789012:assumed-role/Admin/alice.
       No credentials were served.
       allow sts:GetScopedCredentials for that role, or fetch without --policy
```

When the boundary layer succeeded and the requested scope is the one refused, the role can call
`GetScopedCredentials` and the boundary is what forbids it:

```
$ creds get --credential agent-ro --policy file://list-only.json
error: cannot narrow 'agent-ro' to the requested scope sha256:c0a917e25b6d4f03: AWS refused
       sts:GetScopedCredentials (AccessDenied). The boundary of 'agent-ro' (sha256:5be0c2a9d14f7e63)
       does not allow it. No credentials were served.
       add "sts:GetScopedCredentials" to the boundary's Allow statements, or fetch without --policy
```

### The policy is not valid

Each of these is the daemon's `VALIDATION_ERROR`, with a `reason` naming the check. The client
sends the text it read and presents the daemon's message.

Not JSON:

```
$ creds get --credential agent-ro --policy file://list-only.json
error: policy for 'agent-ro' is not valid JSON: expected `,` or `}` at line 4 column 3
       No credentials were served.
```

Too large after normalization:

```
$ creds boundary set --credential agent-ro --policy file://everything.json
error: policy for 'agent-ro' is 2,311 bytes in normal form; the limit is 2,048
       shorten it: whitespace is not counted, but every key and value is
```

The size counted is the compact, sorted form the daemon sends, not the file's size and not the
indented form `credentials.toml` stores.

A repeated key:

```
$ creds boundary set --credential agent-ro --policy file://ro.json
error: policy for 'agent-ro' repeats the key "Effect" in Statement[0]
       a policy may name each key once
```

Valid JSON that AWS will not parse as a policy:

```
$ creds get --credential agent-ro --policy '{"Statement":"s3:*"}'
error: requested scope for 'agent-ro' refused by AWS (MalformedPolicyDocument): Syntax errors in policy
       No credentials were served.
```

### The credential cannot be scoped

```
$ creds boundary set --credential gh-token --policy file://ro.json
error: 'gh-token' is a jwt credential; only AWS session credentials can carry a boundary

$ creds get --credential gh-token --policy file://ro.json
error: 'gh-token' is a jwt credential; a requested scope applies only to AWS session credentials
       No credentials were served. Fetch without --policy.
```

### STS is unreachable

Retryable. The fetch fails rather than serving the base session:

```
$ creds get --credential agent-ro
error: cannot narrow 'agent-ro' to its boundary: STS in us-west-2 did not answer (timed out)
       No credentials were served. Try again.
```

A bounded session minted under the current boundary is still served until it expires, even when
minting its successor fails. Renewal starts 15 minutes before expiry, so an outage shorter than
about 14 minutes is not seen at all. A longer one fails fetches, as above, once that session
expires.

The same rule tells each cause what to do. Every one serves nothing; the remediation differs:

| Cause | Remediation |
|---|---|
| AWS refused the policy | change the policy, or the role's permissions |
| the session is expired or invalid | sign in again |
| STS did not answer, after the client's own retries | try again later |

### The boundary was edited by hand

The edit is drift, like any edit to `credentials.toml` (`drift-detection` ux.md):

```
$ vi "$(creds config path)/credentials.toml"     # delete the boundary_policy line

$ creds get --credential agent-ro
error: config drifted: credential sources (credentials.toml) have drifted from their sealed
       snapshot; run: creds revalidate
```

`creds revalidate` shows the diff, including the removed boundary, and needs approval.

### Through the AWS CLI

`credential_process` passes the message through to the AWS CLI's error:

```
$ aws s3 ls s3://build-artifacts --profile agent-ro
Error when retrieving credentials from custom-process: error: cannot narrow 'agent-ro' to its
boundary sha256:9f2c4e1b7a0d3c58: AWS refused sts:GetScopedCredentials (AccessDenied) …
```

### Through JSON-RPC

```
← {"jsonrpc":"2.0","id":7,"error":{"code":-32000,"message":"cannot narrow 'agent-ro' to its boundary sha256:9f2c4e1b7a0d3c58: AWS refused sts:GetScopedCredentials (AccessDenied)","data":{"code":"SCOPE_DENIED","reason":"access_denied","layer":"boundary","digest":"sha256:9f2c4e1b7a0d3c58…","remediation":"allow sts:GetScopedCredentials for arn:aws:sts::123456789012:assumed-role/Developer/alice, or remove the boundary: creds boundary unset --credential agent-ro"}}}
```

A client that does not recognize `SCOPE_DENIED` still sees a failure, never material.

A document the daemon refuses is `VALIDATION_ERROR`:

```
← {"jsonrpc":"2.0","id":7,"error":{"code":-32000,"message":"policy for 'agent-ro' repeats the key \"Effect\" in Statement[0]","data":{"code":"VALIDATION_ERROR","reason":"duplicate_key","layer":"scope","remediation":"name each key once"}}}
```

## Operations table

| Command | Method | Approval |
|---|---|---|
| `creds boundary set` on a credential with no boundary | `boundary/set` | none |
| `creds boundary set` replacing a boundary | `boundary/set` | Touch ID or `sudo` |
| `creds boundary set` with the same policy | `boundary/set` | none; nothing changes |
| `creds boundary unset` | `boundary/unset` | Touch ID or `sudo`; none when there is no boundary |
| `creds boundary show` | `boundary/get` | none |
| `creds bootstrap --boundary-policy` | `credential/bootstrap` | as for bootstrap |
| `creds get --policy` | `credential/get` | none |

## Appendix — sample policies for agents

These are starting points, not recommendations for any one account. Each fits the 2,048-byte
limit in normal form; the size is given with each. Validate a policy with IAM Access Analyzer
before you rely on it, and try it with `creds get --policy` before you make it a boundary.

### How a scope down policy differs from an identity policy

Four rules from the IAM User Guide decide how every sample below is written:

1. **Nothing is allowed unless the policy allows it.** A scope down policy with no applicable
   `Allow` denies the request. A policy made only of `Deny` statements denies everything. A deny
   list is therefore written as one `Allow` with `NotAction` (Samples 1 and 5), or as `Allow *`
   followed by `Deny` statements (Samples 2 and 3). AWS documents the two as equivalent.
2. **A resource policy does not grant through a scope layer.** When a same-account bucket or key
   policy names the session or `"*"`, an `AssumeRole` session gets that access even if its
   session policy omits it. A scoped session does not. The scope down policy must allow the
   action itself.
3. **Narrowing further needs `sts:GetScopedCredentials`.** A requested scope on top of a boundary,
   and any layer a consumer adds, is a call made with the narrowed session. A boundary written as
   an allow list must include the action, as Sample 6 does, or nothing can narrow it further.
4. **Some things a policy cannot stop.** `sts:GetCallerIdentity` needs no permission. Calls that are
   not signed with the session, such as `AssumeRoleWithWebIdentity` with a token the agent holds,
   are not governed by it.

### Close the escape hatches first

A scope only binds calls made with the scoped session. An agent that can obtain a different
session has left the scope. Every boundary for an agent should deny at least:

| Action | Why |
|---|---|
| `sts:AssumeRole*`, `sts:GetFederationToken` | A new role or federated session carries none of the scope's layers. AWS's own deny-list example for agents denies `sts:AssumeRole*`. |
| `iam:*` | Creating access keys, editing a role's trust or permissions, or `iam:PassRole` to a service that then runs code under another role (Lambda, EC2, ECS, CloudFormation). |
| `organizations:*`, `account:*` | Account-wide settings and membership. |
| `sso:*`, `identitystore:*` | Permission sets and assignments in IAM Identity Center. |

`aws:ViaAWSMCPService` and `aws:CalledViaAWSMCP` are not a substitute. AWS sets them only on
calls that arrive through an AWS-managed MCP server, not on calls an agent makes with
credentials credsd served.

### Sample 1 — everything except identity and escape (boundary, 372 bytes)

The shape of the AWS managed policy `PowerUserAccess`, plus the role-escape actions from AWS's
`GetScopedCredentials` deny-list example. IAM and Organizations stay readable.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "EverythingExceptIdentityAndEscape",
      "Effect": "Allow",
      "NotAction": [
        "iam:*",
        "organizations:*",
        "account:*",
        "sso:*",
        "identitystore:*",
        "sts:AssumeRole*",
        "sts:GetFederationToken"
      ],
      "Resource": "*"
    },
    {
      "Sid": "ReadIdentity",
      "Effect": "Allow",
      "Action": [
        "iam:Get*",
        "iam:List*",
        "organizations:Describe*",
        "organizations:List*"
      ],
      "Resource": "*"
    }
  ]
}
```

### Sample 2 — no destruction, no blinding the audit trail (boundary, 1,245 bytes)

Keeps the role's permissions except identity changes, irreversible deletes, and turning off the
records that would show what the agent did. The delete and policy actions follow the AWS API MCP
server's sample `denyList` and `elicitList`, extended to backups, keys, and logging.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowByDefault",
      "Effect": "Allow",
      "Action": "*",
      "Resource": "*"
    },
    {
      "Sid": "DenyIdentityAndEscape",
      "Effect": "Deny",
      "Action": [
        "iam:*",
        "organizations:*",
        "account:*",
        "sts:AssumeRole*",
        "sts:GetFederationToken"
      ],
      "Resource": "*"
    },
    {
      "Sid": "DenyDestruction",
      "Effect": "Deny",
      "Action": [
        "ec2:TerminateInstances",
        "ec2:DeleteSnapshot",
        "ec2:DeleteVolume",
        "rds:DeleteDB*",
        "rds:ModifyDBInstance",
        "dynamodb:DeleteTable",
        "dynamodb:DeleteBackup",
        "s3:DeleteBucket",
        "s3:DeleteBucketPolicy",
        "s3:PutBucketPolicy",
        "s3:PutLifecycleConfiguration",
        "s3:DeleteObjectVersion",
        "lambda:DeleteFunction",
        "cloudformation:DeleteStack",
        "kms:ScheduleKeyDeletion",
        "kms:DisableKey",
        "kms:PutKeyPolicy",
        "secretsmanager:DeleteSecret",
        "backup:DeleteBackupVault",
        "backup:DeleteRecoveryPoint",
        "route53:DeleteHostedZone",
        "eks:DeleteCluster",
        "ecr:DeleteRepository"
      ],
      "Resource": "*"
    },
    {
      "Sid": "DenyBlindingAudit",
      "Effect": "Deny",
      "Action": [
        "cloudtrail:StopLogging",
        "cloudtrail:DeleteTrail",
        "cloudtrail:UpdateTrail",
        "cloudtrail:PutEventSelectors",
        "logs:DeleteLogGroup",
        "logs:DeleteLogStream",
        "logs:PutRetentionPolicy",
        "guardduty:DeleteDetector",
        "guardduty:UpdateDetector",
        "config:StopConfigurationRecorder",
        "config:DeleteConfigurationRecorder"
      ],
      "Resource": "*"
    }
  ]
}
```

`s3:DeleteObject` is left allowed so an agent can clean up after itself. With versioning on, a
delete leaves the previous version, and `s3:DeleteObjectVersion` is denied.

### Sample 3 — hands off anything tagged production (boundary, 442 bytes)

Denies every action on a resource tagged `environment=production`, and denies adding or removing
the `environment` tag on anything, so the agent cannot retag its way in or out.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowByDefault",
      "Effect": "Allow",
      "NotAction": [
        "iam:*",
        "sts:AssumeRole*"
      ],
      "Resource": "*"
    },
    {
      "Sid": "HandsOffProduction",
      "Effect": "Deny",
      "Action": "*",
      "Resource": "*",
      "Condition": {
        "StringEquals": {
          "aws:ResourceTag/environment": "production"
        }
      }
    },
    {
      "Sid": "NoRetaggingIntoOrOutOfProduction",
      "Effect": "Deny",
      "Action": "*",
      "Resource": "*",
      "Condition": {
        "ForAnyValue:StringEquals": {
          "aws:TagKeys": [
            "environment"
          ]
        }
      }
    }
  ]
}
```

This only covers actions whose resources support `aws:ResourceTag`. An action that does not
support it has no tag to match, so the `Deny` does not apply to it. Check the Service
Authorization Reference for the services the agent uses.

### Sample 4 — one task: read one release from one bucket (requested scope, 426 bytes)

The per-request shape: allow exactly what one step needs. The last statement lets whatever
receives the session narrow it further. Leave it out to forbid that.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ListOnePrefix",
      "Effect": "Allow",
      "Action": "s3:ListBucket",
      "Resource": "arn:aws:s3:::build-artifacts",
      "Condition": {
        "StringLike": {
          "s3:prefix": [
            "release/1.4/*"
          ]
        }
      }
    },
    {
      "Sid": "ReadOnePrefix",
      "Effect": "Allow",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::build-artifacts/release/1.4/*"
    },
    {
      "Sid": "AllowFurtherNarrowing",
      "Effect": "Allow",
      "Action": "sts:GetScopedCredentials",
      "Resource": "*"
    }
  ]
}
```

```
creds get --credential agent-ro --policy file:///Users/alice/policies/release-1.4.json --format credential-process
```

### Sample 5 — one region only (boundary or requested scope, 231 bytes)

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "OneRegionOnly",
      "Effect": "Allow",
      "NotAction": [
        "iam:*",
        "organizations:*",
        "account:*",
        "sts:AssumeRole*"
      ],
      "Resource": "*",
      "Condition": {
        "StringEquals": {
          "aws:RequestedRegion": [
            "us-west-2"
          ]
        }
      }
    }
  ]
}
```

Global services such as IAM, Route 53, and CloudFront report their own region, usually
`us-east-1`, so this blocks them as well. That is usually wanted for an agent.

### Sample 6 — observe, without the secret stores (boundary, 736 bytes)

An allow list for an agent that investigates but does not change anything. It deliberately does
not use `ReadOnlyAccess`: the AWS API MCP server's documentation warns that read-only operations
can still return credentials or sensitive data.

It treats three kinds of place a secret can be read from differently:

- **Secret stores**, built to hold secrets: `secretsmanager:GetSecretValue`, `ssm:GetParameter*`,
  and `kms:Decrypt`, as well as `s3:GetObject`. They are absent from the allow list, so they are
  denied without a `Deny`.
- **Configuration that often carries secrets**: Lambda environment variables, ECS task definition
  environment, and EC2 user data. These are not meant for secrets, but are commonly used for
  them. Lambda is left out of the allow list, because `lambda:ListFunctions` and
  `lambda:GetFunctionConfiguration` both return environment variables. The others are denied
  explicitly, because `ecs:Describe*` and `ec2:Describe*` would otherwise allow them.
- **Application output**: log events, log query results, and CloudFormation stack outputs. They
  are allowed, because reading them is what the agent is for. They hold a secret only if an
  application logged one or a template output one.

This keeps the agent out of the secret stores and the common configuration channels. It does not
guarantee the session cannot read a secret: that depends on what your applications log and your
templates output.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ObserveWithoutSecretStores",
      "Effect": "Allow",
      "Action": [
        "cloudwatch:Describe*",
        "cloudwatch:Get*",
        "cloudwatch:List*",
        "logs:Describe*",
        "logs:FilterLogEvents",
        "logs:GetLogEvents",
        "logs:StartQuery",
        "logs:GetQueryResults",
        "xray:Get*",
        "xray:BatchGetTraces",
        "ec2:Describe*",
        "ecs:Describe*",
        "ecs:List*",
        "cloudformation:Describe*",
        "cloudformation:List*",
        "health:Describe*",
        "tag:GetResources"
      ],
      "Resource": "*"
    },
    {
      "Sid": "DenyConfigurationThatOftenCarriesSecrets",
      "Effect": "Deny",
      "Action": [
        "ecs:DescribeTaskDefinition",
        "ec2:DescribeInstanceAttribute",
        "ec2:DescribeLaunchTemplateVersions"
      ],
      "Resource": "*"
    },
    {
      "Sid": "AllowFurtherNarrowing",
      "Effect": "Allow",
      "Action": "sts:GetScopedCredentials",
      "Resource": "*"
    }
  ]
}
```

### Combining levels

Layers intersect, so a broad boundary and a narrow request compose. A credential bounded by
Sample 2 and fetched with Sample 4 can read `release/1.4/` and nothing else. A credential bounded
by Sample 6 and fetched with Sample 4 gets a session that can read nothing from the bucket,
because S3 is not in Sample 6: a layer can only take permissions away.

### Caveats from the AWS documentation

- Scoped credentials are not accepted by Amazon MemoryDB, AWS Quick, Amazon CloudSearch, older
  Amazon Neptune engines, and older Amazon OpenSearch Service software releases.
- Services that cache AWS KMS data keys without session context may still return data that the
  role decrypted recently, even when the scope removes `kms:Decrypt`.
- The `GetScopedCredentials` CloudTrail event records the full policy document. Do not put
  anything in a policy that the account's CloudTrail readers should not see.

### Sources

- IAM User Guide, [Permissions for GetScopedCredentials](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_getscopedcredentials.html): the deny-list example, the explicit-permission rule, revocation, and the unsupported services.
- IAM User Guide, [Scope down policies](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies.html#policies_scope-down): the no-`Allow` rule and same-account resource policies.
- AWS managed policy reference, [PowerUserAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/PowerUserAccess.html): the `NotAction` shape of Sample 1.
- awslabs/mcp, [AWS API MCP Server](https://github.com/awslabs/mcp/tree/main/src/aws-api-mcp-server): the `ReadOnlyAccess` warning, and the sample `denyList` and `elicitList` behind Sample 2.
- aws/agent-toolkit-for-aws, the read-only cost-audit agent's role (`plugins/aws-startup-advisor/skills/prompt-library-for-startups/references/prompt-library/read-only-aws-cost-optimization-audit/03-prerequisites.md`): an allow list paired with a `Deny` of purchase actions. Also the `aws:ViaAWSMCPService` and `aws:CalledViaAWSMCP` examples (`skills/specialized-skills/end-user-computing-skills/amazon-workspaces-agent-access/references/replay-session.md`).
