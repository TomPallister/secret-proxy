# Trusted desktop connection setup

These primitives support an attended host-side onboarding controller. They do not give an agent
workspace access to reusable credentials or authority to change proxy policy. Source tests are not
live Google-consent or installation acceptance. Coordinate lifecycle/trust changes with all consumers.

## Google Desktop consent broker

`googleconsent.py` is a **trusted macOS host broker**, not a client-side token exchange or runtime
HTTP route. A controller supplies approved Desktop OAuth client inputs through a private stdin pipe
and receives the offline grant through a private stdout pipe for immediate vault persistence. It
must never place that grant in argv, logs, agent environments or temporary files. The existing
Google runtime provider continues to own refresh and inject derived access tokens upstream.

Protocol:

- Arguments: `--account EMAIL --services gmail,calendar,drive,docs,sheets,slides --access read|write`,
  optionally `--ca /path/to/approved-public-ca.pem`. Pick a nonempty subset of services.
- Input: JSON with exactly `client_id` and `client_secret`, at most 32 KiB, through an actual pipe.
- Success: stdout JSON with `refresh_token`, exit 0. The trusted caller must persist it securely.
- Failure: stdout JSON with a fixed `error` code, exit 1; generic stderr. Codes include `denied`,
  `timeout`, `scopes`, `account`, `offline`, `exchange`, `browser`, `client`, and `failed`.
- Never show stdout to a terminal/log/agent. Normal terminal or regular-file descriptors are refused.

The app must be an organisation-approved **Desktop** client with selected APIs enabled. External
apps in Testing may have seven-day refresh grants. The broker does not create/publish the app or
change organisation policy. It opens the browser, uses S256 PKCE/random state and an ephemeral
127.0.0.1 callback, and verifies the returned email and scopes. Wider previous grants are refused
rather than silently accepted. Any revocation/re-consent affecting other consumers is explicit.

Fixed HTTPS token/userinfo endpoints, no redirects or ambient proxies, normal TLS verification,
bounded responses/timeouts, exact callback authority/path/state, duplicate-query and replay refusal,
no callback logging, and generic browser messages limit accidental disclosure. Extra CA roots are
explicit; TLS is never disabled. Python memory zeroisation is not guaranteed. A malicious same-user
or root process remains outside this host trust boundary.

## Reviewed connection-policy updates

`macos_install.py --update-connections --expect-connections SHA256` is a distinct, mutually exclusive
update mode. All normal installer source, ownership, registration, lifetime-lock and stopped-resource
checks still apply. No implicit update during installation/startup.

The caller must first have the reviewed controller staged **with unchanged policy**. The current
`source.json` commit must equal `--commit`, ensuring startup understands the interruption marker.
Code staging/build/lifecycle approval are separate; this mode is not an automatic upgrade.

The previous digest is SHA256 of UTF-8 compact sorted-key JSON:

```
{"environment": <installed client.json environment>, "manifest": <parsed installed manifest.json>}
```

`connections_fingerprint()` implements the canonical encoding. A reviewed candidate is validated
normally, then compared against installed policy. Only `secrets` and `githubLogins` in the manifest,
and `environment` in the client binding, may differ. Vaults, login store, clients, all other global
manifest fields, registration/bindings and other private policy remain identical. A stale digest,
mixed update modes, incomplete installation, running/uninspectable resource or existing interruption
marker refuses without applying the connection update.

A fresh controller may explicitly provision `"loginStore": {"vault": "Logins", "reserve": true}`
while no proxy-owned login is enabled. This reserves the separately granted write vault for later
connection updates without activating any provider. Omission retains the existing requirement for an
enabled login; `reserve`, if present, must be exactly true. This is global policy and cannot be toggled
by `--update-connections`. Removing a provider does not withdraw the reserved vault's service-account
grant; the operator must do that separately.

Application creates/fsyncs an exclusive `connection-update.pending` marker, atomically replaces
manifest and client files preserving owner/mode, and fsyncs parent directories. Ordinary failures
attempt to restore both previous byte sequences. Uncertain restoration or process/power loss leaves
the marker, and **startup refuses before engine/bootstrap work**. Successful application or complete
rollback removes/fsyncs the marker directory. Do not delete a marker to bypass the refusal: inspect
and reconcile both files against reviewed evidence under the same stopped-instance discipline.

An explicit restart is required. This does not restart workloads, select a VPN, delete vault items,
revoke OAuth grants or hot-reload cached values. Changed interception names can regenerate constrained
CA material; clients may need reopening. The caller must account for other consumers and any separate
workspace-configuration update. There is no automatic cross-project rollback.

## Offline verification

`./test.sh` includes loopback/synthetic-transport broker tests and disposable installer transaction
tests. `uv run --locked python connection_mutations.py` deliberately breaks the relevant guards in
throwaway source copies and requires a passing baseline. No real consent, vault access, sudo install,
proxy restart, company trust change or paid inference is performed by these checks.
