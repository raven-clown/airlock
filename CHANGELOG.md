# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `${NAME:-default}` in a config value uses `default` when `NAME` is unset or empty. `${NAME}` is still an error when the variable is unset.
- `airlock version` also prints the commit it was built from, with `(modified)` for a dirty tree, and the Go version. The commit line is left out when the build recorded no VCS info, as in the container image.
- `audit.Redact` returns a deep copy of tool arguments with the values of the given keys replaced by `"[redacted]"`, matching keys without regard to case at any depth in nested maps and slices.
- A `stdio.allowed_commands` entry can be a mapping with `command` and `args`, which pins the arguments too: a server created or changed through the admin API must match each argument against the pattern at its place, with none missing and none extra, or it is refused naming `args`. A plain pattern still allows any arguments.

### Changed

- A session belongs to the caller that opened it, through mcp-go's `WithSessionOwner` (mark3labs/mcp-go#1313). Another caller's session ID now gets 404 `Not Found` instead of 403. Airlock's own session table is gone, so its per-caller cap and idle expiry went with it.
- An error for unset `${NAME}` variables in a config value names all of them once, in the order they appear: `variables GITHUB_TOKEN, SLACK_TOKEN are not set`. One missing name keeps the old wording.
- A config value that already holds a literal `${NAME:-text}` is now expanded, since `:-` is read as a default. A value that held such text before needs a variable set for it, or its default changed.
- Built with Go 1.27.5, which fixes vulnerabilities in the standard library's `net/http` and `encoding/json`.

## [0.2.0] - 2026-11-21

### Added

- OIDC sign-in from any provider through discovery and a cached JWKS, set in `settings.oidc` (`issuer`, `audience`, `jwks_url`, `subject_claim`, `groups_claim`, `profile_claim`). A 401 points MCP clients at `/.well-known/oauth-protected-resource`, and an issuer that cannot be reached answers 503 `auth_unavailable`. The issuer and its keys must be served over https, or plain http on a loopback address.
- The `admin`, `viewer` and `member` roles from `role_bindings`.
- The admin API under `/admin/v1/`, described in `api/openapi.yaml` and served at `/admin/v1/openapi.yaml`: status, tools, servers, rules, API keys (with revoke), role bindings, settings, profiles, profile bindings, `/me`, `/me/tools`, `/check` and `/audit` with filters. Lists page with `cursor` and `limit`, writes take `If-Match`, PATCH is a JSON merge patch, items from the file are read-only, and every write is checked against the whole config, stored with its audit record and live on that instance before the answer. Server `env` values and secret-looking header values must be `${VAR}` references, so the API never stores a secret.
- On a store with no role bindings, `airlock serve` prints an admin API key once to stderr. `airlock bootstrap-key` makes a new one, and `airlock keys new` prints a key with its config file entry.
- Limits from the shared mothership profiles: `profiles`, `profile_bindings`, `settings.default_profile` and `settings.org_profile`, with `requests` and `tools.calls` (`rate`, `concurrency`). Requests over the limit get 429 with `Retry-After`, every response sends `RateLimit-Policy` and `RateLimit`, and `limits.max_inflight` answers 503 `overloaded` past a per-instance cap.
- `/metrics` with `airlock_requests_total`, `airlock_request_duration_seconds`, `airlock_inflight_requests`, `airlock_limited_total`, `airlock_events_dropped_total` and airlock's own tool, backend, auth and reload series. `ops_listen_addr` moves `/metrics`, `/healthz` and `/readyz` to their own port.
- OTLP/HTTP traces with `telemetry.otlp_endpoint`, `otlp_headers` and `sample_ratio`, and a `traceparent` sent to backends under airlock's own span.
- Each release attaches `airlock` binaries for Linux, macOS and Windows on amd64 and arm64 with `checksums.txt`, and pushes a container image to `ghcr.io/raven-clown/airlock` that runs `airlock serve` on port 8080 with SQLite in `/data`.

### Changed

- Errors from `/mcp` before the MCP layer, such as a missing token, use the shared `{"error": {"code", "message"}}` shape.
- A `streamable_http` server's `url` must be an absolute http or https URL. A relative one, which never worked, now fails the config load.

### Fixed

- `${VAR}` references in `auth.headers` and `auth.discovery_headers` of Streamable HTTP servers are resolved from airlock's environment instead of being sent as written.

### Security

- airlock no longer follows a redirect from a `streamable_http` backend to another scheme, host or port, so a backend can't send the forwarded headers and token somewhere else (GO-2026-6911). A request to a backend that redirects that way, even from `http` to `https`, now fails: set `url` to the address it ends up at.

## [0.1.0] - 2026-11-05

### Added

- One MCP endpoint in front of stdio and Streamable HTTP servers, with tools prefixed as `<server>__<tool>`.
- API key login, allow and deny rules per user, group and key, and tool lists filtered to what each caller may use.
- Audit records for every tool call, including denied ones, on stdout or in a file.
- `airlock serve --config file` over HTTP at `/mcp`, and `airlock serve --stdio` for one local client, with `/healthz`, `/readyz`, an `Origin` check and config reload when the file changes.
- State in SQL: embedded SQLite by default, Postgres for teams and replicas (`storage.driver`, `storage.dsn`), with migrations at startup and `airlock migrate`.
- Resources in the config file are provisioned into the database, and every instance reloads within two seconds of any change.
- Audit records always go to the `audit_events` table and are kept for `audit.retention` (30 days by default).
- `role_bindings` and `settings` in the config file. `allowed_origins` moved to `settings.allowed_origins`.

[Unreleased]: https://github.com/raven-clown/airlock/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/raven-clown/airlock/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/raven-clown/airlock/releases/tag/v0.1.0
