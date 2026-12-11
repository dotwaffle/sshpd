# sshpd

`sshpd` relays an SSH byte stream through HTTPS and WebSockets.
The backend TCP connection survives a lost WebSocket connection.
SSH host-key verification and SSH user authentication stay between the SSH client and `sshd`.
The project includes the passkey relay server (`sshpd`), an OpenSSH `ProxyCommand` helper with a private credential agent (`sshpc`), and reusable Go relay packages.
Optional OpenTelemetry exports bounded operation spans and aggregate metrics.

## Connect with OpenSSH

`sshpc` supports Linux, macOS, FreeBSD, and Linux inside ChromeOS Crostini.
Install `sshpc` on your `PATH`, then start an explicit login:

```sh
sshpc login --server https://relay.example.com
```

This command starts the private agent if needed.
It prints an approval URL, code, installation ID, and deadline.
Open the URL on a device with your passkey and compare the code and installation ID before approving.
The command does not open a browser.
Approval expires after five minutes by default.
The polling proof stays in the agent and prevents another client from collecting the login grant.

To set a default relay, create a client configuration file:

```json
{"server": "https://relay.example.com"}
```

On Linux and FreeBSD, use `$XDG_CONFIG_HOME/sshpc/config.json`, or `~/.config/sshpc/config.json` when `XDG_CONFIG_HOME` is unset.
On macOS, use `~/Library/Application Support/sshpc/config.json`.
The system default is `/etc/sshpc.json`.
The user file takes priority over the system file, and an empty object allows the system default to apply.
Invalid files stop the command instead of selecting another server.
Files must contain one JSON object with no unknown fields and must not exceed 64 KiB.

For `login` and `proxy`, `--server` overrides configuration.
Alternatively, `--config PATH` selects one file instead of the user and system files.
`sshpc login` prints the configured server and configuration path to stderr.
`sshpc proxy` uses the configured server without writing a notice to stderr.
Configuration files store no credentials.

Use `sshpc proxy` as an OpenSSH `ProxyCommand`:

```sh
ssh -o 'ProxyCommand=sshpc proxy --server https://relay.example.com --host %h --port %p' alice@home.example.com
```

One wildcard rule in `~/.ssh/config` can route a group of destinations through the configured default relay:

```sshconfig
Host *.internal.example
    ProxyCommand sshpc proxy --host %h --port %p
```

Add `--server https://relay.example.com` to pick a relay for that block explicitly.
Put specific host settings before general wildcard rules.
Each requested host and port must match a configured relay destination alias.
OpenSSH verifies host keys and performs SSH authentication through its own SSH agent without changing `SSH_AUTH_SOCK`.
`sshpc proxy` writes only SSH bytes to stdout, never starts a login, and does not expand SSH aliases or slash-separated bastion paths.

Without `--server`, `status` and `logout` cover every server known to the running local agent:

```sh
sshpc status
sshpc logout
```

Use `--server` to limit either command to one relay:

```sh
sshpc status --server https://relay.example.com
sshpc logout --server https://relay.example.com
```

An agent must be running for `status` and `logout`, and the configured default server does not narrow all-server commands.
`status` returns a JSON object with `client_id` and a sorted `servers` array reporting cached login state, pending approvals, and expiry.
Logged-out and expired entries stay visible until the agent restarts.
`logout` cancels pending approvals and revokes stored native logins, including expired logins, returning a JSON array of `server` and `logged_out` results.
Successful logout closes streams from that native login and preserves browser and other-device logins.
If a server is unreachable, `logout` keeps its credentials for retry, continues with other servers, and exits with an error.

The default agent socket is `~/.ssh/sshpd/agent.sock`.
Pass `--agent-socket /absolute/private/path/agent.sock` to override it.
The socket directory must belong to your UID with mode `0700`, and the socket, lock file, and non-secret installation ID file use mode `0600`.
Both peers check the other process's UID.
The installation ID survives agent restarts, while bearer tokens and polling proofs remain in memory only.
Run `sshpc agent --agent-socket /absolute/private/path/agent.sock` in the foreground to inspect startup failures.

Fresh `sshpc proxy` connections obtain one-use tickets (30 seconds by default) bound to the canonical destination and current login, checking server revocation on each request.
Admission grants expire after 12 hours by default with no automatic renewal.
After admission, the helper owns its SID and replay buffers, so agent exit does not close established streams.
New connections after agent loss or reboot require another `sshpc login`.
Reconnect uses only the SID and byte offsets across a 30-minute default `--resume-window` with bounded jittered backoff and 30-second WebSocket keepalive pings.
Normal backend closure or definitive SID loss ends the helper without creating a new backend connection, and server restart ends all streams and SIDs.

## Connect from ChromeOS Terminal

Use these relay options with your saved SSH destination:

```text
--proxy-host=relay.example.com --proxy-port=443 --proxy-mode=corp-relay-v4@google.com --relay-method=direct --relay-protocol=v2 --use-ssl --resume-connection
```

Add `--ssh-agent=gsc` when using ChromeOS PIV security-key authentication.
The server provides `/endpoint` (with the five-byte XSSI prefix expected by libapps), `/cookie?version=2&method=direct`, and the authenticated `close` popup flow.
Browser cookies use `Secure`, `HttpOnly`, and `SameSite=None`, and a profile cookie keeps the replacement identity stable across logins.
Login expiry blocks new streams without renewing the login, while existing streams and SID resumes stay valid until retention ends or revocation occurs.
Browser sign-out remains available after login expiry (including through `/login?expired=1`) and closes streams from that login only.

## Configure the server

Copy [examples/sshpd.json](examples/sshpd.json) to your configuration location and set `public_origin` and `rp_id` before enrolling passkeys.
Use a persistent local directory for `state_dir` owned by the server UID with mode `0700`.
The server creates a missing state directory with mode `0700` and rejects existing directories with broader permissions.
For Docker behind Caddy, copy [examples/compose/](examples/compose/README.md) to `deploy/` (ignored by Git) or a private directory outside the repository before adding local hostnames.
See [examples/Caddyfile](examples/Caddyfile) for standalone Caddy proxy and log-redaction settings.

```sh
sshpd serve --config /etc/sshpd.json
```

Startup runs database migrations before opening listeners, and invalid configuration or migration errors stop startup.
The configuration decoder accepts one JSON object, rejects unknown fields and trailing values, and parses durations as Go duration strings such as `"30m"`.
Passkey ceremonies run on `public_origin`, whose host must match `rp_id` or one of its subdomains.
`terminal_origins` lists exact origins permitted for relay discovery and browser WebSocket upgrades without allowing passkey ceremonies there.

| Field | Default | SIGHUP | Purpose |
| --- | --- | --- | --- |
| `listen` | `"127.0.0.1:8080"` | No | HTTP listen address for the local reverse proxy |
| `state_dir` | Required | No | Absolute owner-only directory for SQLite, backups, and `admin.sock` |
| `public_origin` | Required | No | Exact HTTPS origin for passkey ceremonies and enrollment links |
| `rp_id` | Required | No | WebAuthn relying-party domain matching `public_origin` |
| `terminal_origins` | `["chrome-untrusted://terminal"]` | No | Exact origins permitted for relay discovery and WebSocket upgrades |
| `allow_no_uv` | `false` | No | Compatibility mode allowing passkeys without user verification |
| `login_ttl` | `"12h"` | No | Browser and native admission lifetime |
| `invite_ttl` | `"15m"` | No | Enrollment invitation lifetime |
| `ceremony_ttl` | `"5m"` | No | Passkey registration and assertion ceremony lifetime |
| `approval_ttl` | `"5m"` | No | Pending native login approval lifetime |
| `ticket_ttl` | `"30s"` | No | One-use native WebSocket admission ticket lifetime |
| `destinations` | Required | Yes | Allowed alias host/port pairs and backend TCP endpoints |
| `drop_removed` | `false` | Yes | Close existing streams when reload removes or retargets a destination |
| `strict_audit` | `false` | No | Reject new admissions if the start audit event cannot be recorded |
| `trusted_proxies` | `[]` | No | Up to 64 IPv4/IPv6 proxy CIDRs trusted for `X-Forwarded-For` |
| `telemetry.enabled` | `false` | No | Enable OTLP HTTP trace and metric export |
| `telemetry.sample_ratio` | `0.1` | No | Trace sampling ratio between `0` and `1` |
| `limits.sessions` | `1024` | No | Maximum concurrent relay sessions |
| `limits.sessions_per_user` | `32` | No | Maximum concurrent sessions per user |
| `limits.replay_bytes` | `1048576` | No | Per-session replay buffer cap in bytes (1 MiB) |
| `limits.replay_budget` | Min(64 MiB, 10% mem) | No | Aggregate replay capacity cap across all sessions |
| `limits.retention` | `"30m"` | No | Maximum lifetime of a detached stream |
| `limits.eviction_age` | `"1m"` | No | Minimum detached age before memory-pressure eviction |
| `limits.replacement_age` | `"1m"` | No | Minimum detached age before fresh-connection replacement |
| `limits.oldest_first` | `false` | No | Evict detached sessions oldest-first instead of largest-first |
| `limits.pressure_high` | `0.8` | No | Memory fraction that starts detached-session eviction |
| `limits.pressure_low` | `0.7` | No | Target memory fraction when pressure eviction stops |

A missing destination alias port defaults to `22`, and aliases under one destination ID share replacement identity even if the backend address changes.
Send `SIGHUP` after replacing the configuration file to reload `destinations` and `drop_removed` without restarting.
Invalid reloads preserve the current destination list, and every reload fences pending admissions and backend dials.
With `drop_removed: false`, existing streams drain and keep their SIDs.

Replay buffers use ring storage that grows on demand, shrinks when utilization falls, applies backpressure at `replay_bytes`, and counts against `replay_budget`.
Periodic 30-second WebSocket pings detach unresponsive peers so abandoned streams become eligible for retention, replacement, and pressure cleanup.
A fresh successful backend dial can replace older detached streams matching the same user, client identity, and destination ID, while attached streams coexist and failed dials preserve candidates.
Standalone startup applies `automemlimit` once while respecting an explicit `GOMEMLIMIT`.
Pressure eviction protects attached sessions and rejects new admissions if no detached victim is eligible.
No SID, backend stream, or pending passkey ceremony survives a server restart.

## Enroll and manage passkeys

Administration runs only over `<state_dir>/admin.sock` (mode `0600`) with kernel peer-UID checks and no public HTTP route.

```sh
sshpd admin --socket /var/lib/sshpd/admin.sock user add alice
sshpd admin --socket /var/lib/sshpd/admin.sock user list
sshpd admin --socket /var/lib/sshpd/admin.sock user invite alice
sshpd admin --socket /var/lib/sshpd/admin.sock key remove alice KEY_ID
sshpd admin --socket /var/lib/sshpd/admin.sock user disable alice
sshpd admin --socket /var/lib/sshpd/admin.sock user recover alice
sshpd admin --socket /var/lib/sshpd/admin.sock user delete alice
```

Both binaries provide subcommand help such as `sshpd admin user --help` and `sshpc proxy --help`, and long flags require two dashes.
`user add`, `user invite`, and `user recover` return a JSON enrollment link whose secret sits in the URL fragment so HTTP requests never carry it.
The enrollment page removes the fragment from the address bar after reading it.
Each user has at most one active invitation, and a new invitation invalidates the previous one.
Page loads and failed registrations do not consume an invitation, while successful registration consumes it in the same transaction that stores the passkey.

Adding a passkey keeps other keys and logins active.
Removing a passkey revokes only its logins and their relay streams.
Disabling or deleting a user closes all attached and detached streams for that user.
Recovery revokes old keys, logins, invitations, and streams, then enables a new enrollment.
Device-bound and synced passkeys are supported, user verification is required unless `allow_no_uv: true`, and authentication logs omit assertions and secrets.

## Storage and backups

Follow the [operations procedure](docs/operations.md) for upgrade, restore, and rollback preparation.

SQLite uses a single-connection pool (`MaxOpenConns(1)`) with WAL mode, a 5000 ms busy timeout, foreign keys, and `synchronous=FULL`, all verified on startup before Goose runs embedded migrations.
Read-modify-write transactions use `IMMEDIATE` mode with bounded retries on typed busy errors.
Account generations and credential versions fence stale ceremonies and concurrent assertions, and network verification stays outside transactions.
Expired invitations are pruned every minute.
Expired browser and native login hashes remain available for passkey revocation and scoped logout until logout, revocation, or server startup removes them, while startup preserves unexpired grants.

```sh
sshpd admin --socket /var/lib/sshpd/admin.sock backup before-update
```

This command writes a consistent [SQLite VACUUM INTO snapshot](https://www.sqlite.org/lang_vacuum.html#vacuum_with_an_into_clause) to `<state_dir>/backups/before-update.db` without interrupting active streams.
Before publishing the file with an atomic link, the server removes logins and invitations with `journal_mode=DELETE` and `secure_delete=ON` so deleted grant bytes are zeroed on disk.
Existing backup files are preserved, and `.partial` files from interrupted backups must never be restored.
To restore, stop the server, replace `admission.db` (owner server UID, mode `0600`, with no stale WAL or SHM files), reapply later revocations before public access, and require fresh sign-ins.

## Audit and proxy logs

The relay emits typed, unsampled lifecycle events using audit correlation IDs separate from protocol SIDs.
Events include ownership, destination, backend address, byte counts, and close reasons while omitting SIDs, cookies, tokens, assertions, and SSH payloads.
The default `slog` sink uses a bounded FIFO queue that tracks overflows or sink failures in `Stats.AuditLost` and drains within one audit timeout on `Close`.
`strict_audit: true` rejects a new admission if its start event cannot be recorded without closing existing streams.

Configure Caddy to strip request URIs, `Cookie`, and `Authorization` headers from access and error logs because reconnect queries carry sensitive SIDs.
Do not enable Caddy's `log_credentials` option.
`stream_close_delay` postpones WebSocket closure during Caddy reloads.
See the [Caddy logging documentation](https://caddyserver.com/docs/caddyfile/directives/log) and [streaming proxy settings](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy#streaming).

By default, the server ignores forwarding headers.
Set `trusted_proxies` to the exact IPv4 or IPv6 CIDRs of proxies you control (changes require a restart).
For trusted transport peers, the server parses `X-Forwarded-For` from right to left, stops at the first untrusted address, falls back to the transport peer on malformed or oversized chains, and ignores `X-Real-IP`.
Audit events record both the validated client IP and transport peer IP for diagnostics only.
Exempt the relay's backend source address (such as the Docker bridge address) from `sshd` fail2ban rules where needed.

## Telemetry

Telemetry is disabled by default.
Set `"telemetry": {"enabled": true, "sample_ratio": 0.1}` and restart the server to enable OTLP HTTP export.
Setting `sample_ratio` to `0` disables sampled traces while keeping metrics and audit events active.

Set `OTEL_EXPORTER_OTLP_ENDPOINT` to the collector base URL, or use the standard `OTEL_EXPORTER_OTLP_TRACES_*` and `OTEL_EXPORTER_OTLP_METRICS_*` environment variables for signal-specific endpoints and auth headers.
Use HTTPS for remote collectors and keep collector credentials outside the repository.
`OTEL_METRIC_EXPORT_INTERVAL` sets the metric interval in milliseconds (default `60000`), and each export has a five-second timeout.
The server uses explicit providers with resource `service.name=sshpd`, does not install global providers, and ignores incoming trace or baggage headers.

Spans cover HTTP authentication, admission, backend dialing, reconnect, lifecycle events, and SQLite transaction phases, ending connect and reconnect spans before stream handling starts.
Spans omit identities, destinations, IPs, SIDs, URLs, headers, credentials, and stream contents.
Trace queues hold up to 256 spans (batch size 64), metric instruments enforce a 64-attribute-set cardinality cap, collector failures never affect admission or resume policy, and shutdown drains within five seconds.

| Metric | Meaning |
| --- | --- |
| `sshpd.operations` | Operation count by fixed operation and outcome |
| `sshpd.operation.duration` | Operation duration in seconds |
| `sshpd.relay.sessions` | Attached and detached session counts |
| `sshpd.relay.dialing` | Pending admissions and backend dials |
| `sshpd.relay.replay.capacity` | Allocated replay capacity in bytes |
| `sshpd.relay.audit.lost` | Dropped or rejected audit events |
| `sshpd.sqlite.busy` | Retried SQLite busy errors |
| `sshpd.sqlite.pool.connections` | Open SQLite connections |
| `sshpd.sqlite.pool.waits` | Cumulative waits for a pooled connection |
| `sshpd.sqlite.pool.wait.duration` | Cumulative pool wait time in seconds |
| `sshpd.sqlite.wal.size` | Current WAL file size in bytes |

## Native protocol library

`client.Open` takes a relay URL, destination, initial admission headers, and a lifetime context, returning a `Conn` that implements `io.Reader`, `io.Writer`, and `io.Closer`.
One reader and one writer can use `Conn` concurrently, and context cancellation unblocks reads, writes, and reconnect attempts.
Initial headers are sent once, HTTP and WebSocket transports reject redirects, and reconnect uses only the SID and byte offsets without repeating admission or opening a fresh backend.
ACK validation rejects offsets beyond bytes offered to the transport, and buffered incoming bytes are delivered before terminal errors.
Normal WebSocket closure (`1000`) maps to `io.EOF`, while `Going Away` (`1001`) and transport drops retry within `ResumeWindow`.
`Conn.Flush(ctx)` waits for acknowledgment of queued output without confirming backend delivery or sending an SSH disconnect.

## Packages and protocol

| Package | Responsibility |
| --- | --- |
| `protocol` | Encode and validate corp-relay-v4 commands |
| `relay` | Own TCP connections, SIDs, replay, quotas, revocation, and audit events |
| `client` | Expose a resumable byte stream with bounded replay |
| `internal/store` | Persist users, passkeys, invitations, and login grants |
| `internal/auth` | Verify WebAuthn ceremonies, approve native logins, and issue admission tickets |
| `internal/agent` | Keep native login credentials in memory behind a private Unix socket |
| `internal/nativeapi` | Define native approval, ticket, and transport messages |
| `internal/peercred` | Check Unix socket ownership and peer UIDs on Linux, macOS, and BSD |
| `internal/daemon` | Integrate relay discovery, login pages, reload, and private administration |
| `cmd/sshpd` | Run the server and private administration commands |
| `cmd/sshpc` | Approve native logins and connect OpenSSH through the relay |

`relay` accepts `Authorizer`, `Resolver`, `Dialer`, and `AuditSink` dependencies without importing authentication or database packages.
SQL and generated `sqlc` types stay inside `internal/store`.
The wire format follows the [libapps relay protocol](https://chromium.googlesource.com/apps/libapps/+/HEAD/nassh/docs/relay-protocol.md), implementing `corp-relay-v4` WebSockets with the `ssh` subprotocol and cookie-v2 direct/close discovery.
Legacy XHR transport is outside scope.

## Build, check, and releases

Use Go 1.26 or later.
Development tools are configured in `mise.toml` and pinned in `mise.lock` for Linux amd64, Linux arm64, and macOS arm64.
Go 1.27 is the default compiler, and Go 1.26 checks compatibility.

```sh
mise install --locked
mise run check
mise run generate
mkdir -p /tmp/build/sshpd/bin
go build -buildvcs=false -o /tmp/build/sshpd/bin/sshpd ./cmd/sshpd
go build -buildvcs=false -o /tmp/build/sshpd/bin/sshpc ./cmd/sshpc
```

`mise run check` runs race tests, release-guard tests (`test:release`), `jactionlint`, `rumdl`, `go vet`, `golangci-lint`, `govulncheck`, and a `CGO_ENABLED=0` build.
`mise run generate` regenerates `sqlc` code from embedded migrations and queries.
The SQLite driver requires no cgo.
To update pinned tools, run `mise lock --bump`, review the lockfile diff, and run `mise run check` before committing.

GitHub Actions runs full checks on pushes to `main` and pull requests, runs race tests on Linux arm64 and macOS arm64, and cross-builds release archives without publishing them.
FreeBSD amd64 release archives are cross-built without a FreeBSD GitHub Actions runner.
Pushing an existing `vMAJOR.MINOR.PATCH` tag (with optional prerelease suffix such as `v0.1.0-alpha.1`) triggers publication after all checks pass.
The workflow does not create tags or update a `latest` image tag.
It publishes a Linux amd64/arm64 container image to `ghcr.io/dotwaffle/sshpd` using `GITHUB_TOKEN`, and uploads compressed archives for Linux amd64/arm64, macOS arm64, and FreeBSD amd64 (`sshpd`, `sshpc`, `README.md`, `sshpd.example.json`, `BUILDINFO`) along with `SHA256SUMS`, `sizes.tsv`, and `container.txt`.
Version-zero and prerelease tags publish as prereleases with automatic latest-release selection disabled, and failed asset uploads leave a draft release for workflow retry.
