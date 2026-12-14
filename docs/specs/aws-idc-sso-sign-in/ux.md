# User Experience: aws-idc-sso sign-in

Terminal output is illustrative. Lines marked `…` stand for output this spec does not change, such
as the account and role pickers and the bootstrap summary.

## The two flows at a glance

| | Default | `--remote` |
|---|---|---|
| Flow | Authorization code with PKCE | Device code |
| Where the browser runs | This machine | Any machine |
| What `creds` shows | A URL to open | A URL and a short code |
| Does `creds` open the browser | No — it prints the URL | Yes, when it can, unless `--no-browser` |
| What the user does | Opens the URL, signs in, clicks Allow | Opens the URL, confirms the code, signs in, clicks Allow |
| How the result returns | Browser redirects to `127.0.0.1` on this machine | The daemon polls until the code is approved |
| Tied to this machine | Yes | No |
| Recorded for `creds login` | Yes | Yes |

## Flow A — bootstrap on a desktop (default)

```
$ creds bootstrap --credential work aws-idc-sso \
    --start-url https://example.awsapps.com/start --sso-region <region>

Open this URL in a browser to complete login:
https://oidc.<region>.amazonaws.com/authorize?response_type=code&client_id=…&redirect_uri=http%3A%2F%2F127.0.0.1%3A52731%2Foauth%2Fcallback&state=…&code_challenge_method=S256&code_challenge=…&scopes=sso%3Aaccount%3Aaccess

…  (account and role pickers, when no pair is named or stored)
…  (bootstrap summary)
```

The user opens the URL, signs in with their usual username, password, and MFA, and clicks Allow.
The browser lands on the daemon's own page at `127.0.0.1` ("credsd received your sign-in. You can
close this tab and return to the terminal."), and the terminal moves on without any further input.

## Flow B — bootstrap over SSH (`--remote`)

```
$ creds bootstrap --credential work aws-idc-sso \
    --start-url https://example.awsapps.com/start --sso-region <region> --remote

Opening browser for SSO authentication...
If the browser doesn't open, visit: https://example.awsapps.com/start/#/device
Enter this code when prompted: ABCD-EFGH

…  (account and role pickers)
…  (bootstrap summary)
```

The user opens the URL on any device, types the code, signs in, and clicks Allow. `remote = true`
is recorded with the credential, so a later `creds login` shows a code again.

## Flow C — a fixed callback port (`--callback-port`)

Identity Center accepts a loopback redirect on any port, so this is never needed for Identity
Center itself. It is for a host whose firewall allows only a known local port, and it is what the
AWS CLI's `--redirect-port` maps to.

```
$ creds bootstrap --credential work aws-idc-sso \
    --start-url https://example.awsapps.com/start --sso-region <region> --callback-port 8400

Open this URL in a browser to complete login:
https://oidc.<region>.amazonaws.com/authorize?…redirect_uri=http%3A%2F%2F127.0.0.1%3A8400%2Foauth%2Fcallback…
```

When the port is taken:

```
creds: could not bind callback port 8400: Address already in use
```

`--callback-port` with `--remote` is rejected before anything is sent:

```
$ creds bootstrap … aws-idc-sso … --remote --callback-port 8400
error: the argument '--remote' cannot be used with '--callback-port <PORT>'
```

## Flow D — `creds login`

While the refresh token still works, nothing interactive happens:

```
$ creds login --credential work
```

Once the Identity Center session has ended, the recorded flow runs again: a URL for a default
credential, or a URL and code for a `--remote` one. No account or role is asked for, because the
credential already stores its pair.

## Flow E — moving between flows

A credential set up over SSH returns to the default with a plain re-bootstrap. No approval is
needed, because only the flow changes:

```
$ creds bootstrap --credential work aws-idc-sso \
    --start-url https://example.awsapps.com/start --sso-region <region>

Open this URL in a browser to complete login:
…
```

Changing the start URL, the region, the pair, the allowed roles, or the identity type is still a
replace that needs approval, whichever flow runs.

## Flow F — failures

### The instance refuses the authorization-code flow

```
creds: IAM Identity Center refused the authorization-code sign-in: <reason>; the device-code flow is available by bootstrapping with remote
To sign in with a device code instead, run the bootstrap again with --remote.
```

The first line is the daemon's message, shown verbatim. `creds` adds the second because the error
carries `data.reason` `"auth_code_refused"`.

Nothing is stored. credsd does not retry with a device code on its own.

### The browser never comes back

```
creds: OAuth login timed out waiting for the browser redirect (5 minutes)
If the browser is on another device, run the bootstrap again with --remote.
```

Nothing is stored. This is the same bound the device-code wait has. `creds` adds the second line
only for `data.reason` `"redirect_timeout"`, so a device-code or picker timeout never shows it. It is how a user
whose credential moved to the default flow on upgrade, on a host with no local browser, finds the
remedy.

### The user clicks Deny

```
creds: the identity provider rejected the login: access_denied
```

### Another process pokes the callback port

Ignored. The listener answers any request without the matching `state` and keeps waiting for the
real redirect.

## Through the AWS CLI

Once a profile's sign-in lives in credsd, the CLI only relays what the daemon sends, so the flow
follows the daemon's rules rather than the CLI's own.

| | `aws sso login` on its own | `aws sso login` with credsd |
|---|---|---|
| Default flow | Authorization code | Authorization code |
| `--use-device-code` | Device code | Device code — the CLI sends `remote: true` |
| `--redirect-port` | Fixed loopback port | Fixed loopback port — the CLI sends `callback_port` |
| `--no-browser` | Prints the URL instead of opening it | Prints the URL instead of opening it — nothing is sent; whoever renders the notification decides, as `creds` does with its own `--no-browser` |
| Who binds the loopback port | The CLI | The daemon |
| Who holds the PKCE verifier | The CLI | The daemon |
| Where the token is stored | Plaintext in `~/.aws/sso/cache/` | Sealed by the daemon |
| Registration | Cached in `~/.aws/sso/cache/` until it expires | New for each browser sign-in, sealed with the token |

The two CLI flag mappings are the CLI's side of the integration. A CLI that sends neither flag
gets the default flow.

## Through JSON-RPC

Default:

```
→ {"jsonrpc":"2.0","id":1,"method":"credential/bootstrap","params":{"credential":"work",
   "provider":{"type":"aws_idc_sso","start_url":"https://example.awsapps.com/start","sso_region":"<region>"}}}
← {"jsonrpc":"2.0","method":"notifications/progress","params":{"type":"authorize_url","url":"https://oidc.<region>.amazonaws.com/authorize?…"}}
← {"jsonrpc":"2.0","id":1,"result":{…}}
```

Device code:

```
→ {…,"provider":{"type":"aws_idc_sso",…,"remote":true}}
← {"jsonrpc":"2.0","method":"notifications/progress","params":{"type":"device_code","verification_uri":"https://example.awsapps.com/start/#/device","user_code":"ABCD-EFGH"}}
← {"jsonrpc":"2.0","method":"notifications/progress","params":{"type":"polling"}}
← {"jsonrpc":"2.0","id":1,"result":{…}}
```

The `provider` tag and the notification envelope are shown as the API reference defines them;
only `remote`, `callback_port`, and the choice of notification are specified here.
