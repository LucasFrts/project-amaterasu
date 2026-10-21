# Login descriptor: pointing amaterasu at a target's login flow

amaterasu can log in over plain HTTP to seed authenticated sessions for the
`auth_hunt` phase (cross-account IDOR, privilege escalation, authed XSS). The
operator describes the login flow as **data** in `credentials.json`, so a new
target needs no code change. This page is the reference; you should not need
to read `agent/login.py` to use it.

## Where it goes

Per target, in the program's apex directory:

```
targets/<apex>/credentials.json
```

A worked example is at `docs/credentials.example.json`. Copy it, fill in real
test-account credentials, and keep the file local. `targets/` is gitignored.

The file has two parts:

- `users`: at least two accounts (user A and user B), each with `label`,
  `username`, `password`, and an optional `note`.
- `login`: the descriptor below. Optional, but seeding will not run without it.

## When seeding runs

Seeding is automatic when all of these hold:

- the vault has at least two users, each with a username and password;
- `sessions/` for the target is empty (an existing or captured session is never
  overwritten);
- `--no-seed-session` was not passed;
- egress is not `off` (or the target is loopback).

Use `--login-descriptor <file.json>` to override the `login` block with a
standalone descriptor file, without editing `credentials.json`. Use
`--target-base` to change the base URL the login path is joined to.

A failed login for one user emits a `session_seed_failed` event with a fixed
reason (no request or response body is logged). The other users are still
seeded.

## Descriptor fields

| Field | Required | Meaning |
|---|---|---|
| `method` | no (default `POST`) | HTTP method for the login request. |
| `path` | yes | Login endpoint, relative to the target base URL. Must be in scope or seeding is refused. |
| `content` | no (default `json`) | Request body encoding: `json` or `form` (`application/x-www-form-urlencoded`). Any other value is an error. |
| `fields` | yes | Maps the credentials into body keys: `{"username": "<body key>", "password": "<body key>"}`. Both keys are required. |
| `extra` | no | Static body fields sent with every login, for example `{"remember": true}` or a CSRF/client-id value. |
| `token` | no | Where to find a bearer token in the response. See below. Omit it for cookie-only logins. |
| `token.from` | with `token` | Must be `json`. |
| `token.path` | with `token` | Dotted path to a string field in the JSON response body, for example `data.accessToken`. Missing or non-string means the login is treated as failed. |
| `token.as_header` | no | Header to send the token in, written as `Name: template`. Put `{token}` where the token goes, for example `Authorization: Bearer {token}`. |
| `token.as_cookie` | no | Cookie name to store the token under, for example `token`. Leave empty or omit if the token is not a cookie. |
| `probe_path` | recommended | Endpoint that returns 200 only when the session is logged in. Used to check the session is live before hunting. |
| `live_marker` | recommended | A substring that appears in the `probe_path` response only when authenticated, for example `"email"`. Strongly preferred over the default check. |

### How the session is built from the response

1. A non-2xx response fails the login.
2. Cookies come from any `Set-Cookie` headers on the response, if present.
3. If `token` is set, the token is read from the JSON body and placed in
   `as_header` and/or `as_cookie`.
4. If neither cookies nor a header result, the login fails.

### Session liveness (`probe_path`, `live_marker`)

The probe sends a GET to `probe_path` with the session's headers and cookies.
The session counts as live only if the response is HTTP 200 and:

- if `live_marker` is set: the body contains that substring, or
- if `live_marker` is empty: the body does not contain a login-related word.
  This fallback is unreliable on single-page apps, which include the word
  "login" in their markup regardless of auth state. **Set `live_marker`
  whenever you can.**

A session that fails the probe is skipped by `auth_hunt`, and the run reports
the authenticated surface as untested. It does not report a clean result.

## Recipes

**JSON login, bearer token in the response (header-only session):**

```json
"login": {
  "method": "POST", "path": "/api/auth/login", "content": "json",
  "fields": {"username": "email", "password": "password"},
  "token": {"from": "json", "path": "data.accessToken",
            "as_header": "Authorization: Bearer {token}"},
  "probe_path": "/api/me", "live_marker": "\"email\""
}
```

**Form login, session cookie set by the server (no token):**

```json
"login": {
  "method": "POST", "path": "/login", "content": "form",
  "fields": {"username": "user", "password": "pass"},
  "extra": {"submit": "Sign in"},
  "probe_path": "/account", "live_marker": "Logout"
}
```

**JSON login that returns a token and also sets a cookie:**

```json
"login": {
  "path": "/v1/session", "content": "json",
  "fields": {"username": "login", "password": "secret"},
  "token": {"from": "json", "path": "token",
            "as_header": "X-Auth-Token: {token}", "as_cookie": "auth"},
  "probe_path": "/v1/me", "live_marker": "\"id\""
}
```

## Header-only sessions

A login that yields only a header and no cookie (the first recipe) is a
**header-only session**. The browser transport routes requests by cookie, so it
cannot route a cookieless identity. amaterasu handles this per identity:

- The seeding step logs a `session_header_only` event and prints a line naming
  the sessions. The line states whether the raw transport is used.
- Requests for a header-only identity go through the raw (egress-proxied)
  transport. They do not go through the browser. Cookie-based identities in the
  same run keep the browser transport.
- Passing `--auth-transport raw` sends every identity through the raw transport.

Header-only identities do not get the browser's Cloudflare challenge handling. If
the target sits behind Cloudflare bot management, the raw transport may be
blocked.

## Troubleshooting

| Symptom (in `events.jsonl`) | Likely cause |
|---|---|
| `session_seed_failed` with `login returned HTTP 4xx` | Wrong `path`, wrong `fields` keys, or wrong test-account credentials. |
| `login response carried no token at descriptor.token.path` | `token.path` does not match the response JSON. Check the real response. |
| `login yielded no cookies or auth headers` | No `token` block and no `Set-Cookie` header. Add a `token` block. |
| `login url out of scope` | `path` resolves to a host outside the program scope. |
| `auth_hunt SKIPPED (no live session)` after seeding | The probe failed. Check `probe_path` returns 200 for the session, and set `live_marker` to a field only an authenticated response contains. |
