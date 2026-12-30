# Redis CLI

## Overview
`redis-cli` is the command-line client for inspecting Redis servers, keyspaces, and ACLs (default TCP port `6379`). In authorized CTF labs, exposed or misconfigured Redis instances often reveal version details, cached tokens, or configuration keys.

## Key Flags
- **`-h <host>` (Host):** IP address or hostname of the Redis server.
- **`-p <port>` (Port):** TCP port (default `6379`).
- **`--user <name>` (ACL Username):** Optional Redis 6+ ACL username.
- **`-n <db>` (Database Index):** Logical database number (default `0`).
- **`--tls` (Use TLS):** Enables encrypted TLS connections.
- **`--insecure` (Skip TLS Verify):** Disables certificate verification when `--tls` is enabled.
- **`<command>` (Positional, Optional):** Single Redis command to run and exit (e.g., `PING` or `INFO server`).

## Common CTF Scenarios

### 1. Server Info
Matches preset: **Server Info** (`-p 6379`, command `INFO server`)

Reports the Redis version, OS, and server uptime.

```sh
redis-cli -h 10.10.10.10 -p 6379 INFO server
```

### 2. Keyspace Summary
Matches preset: **Keyspace Summary** (`-p 6379`, command `INFO keyspace`)

Lists populated logical databases and approximate key counts.

```sh
redis-cli -h 10.10.10.10 -p 6379 INFO keyspace
```

### 3. TLS Ping
Matches preset: **TLS Ping** (`-p 6379 --tls`, command `PING`)

Tests connectivity to a TLS-enabled Redis endpoint.

```sh
redis-cli -h 10.10.10.10 -p 6379 --tls PING
```

## Interactive Terminal & Security Notes

- **Ephemeral Credentials (`REDISCLI_AUTH`):** Passwords entered in PocketSec are passed via the `REDISCLI_AUTH` environment variable rather than `-a <password>` CLI arguments, keeping secrets out of command previews, process lists, and saved logs.
- **Interactive Terminal Mode:** Opens a live `redis-cli` PTY prompt for commands like `PING`, `INFO server`, `INFO keyspace`, `DBSIZE`, `KEYS *`, `ACL WHOAMI`, and `QUIT`.
- **Save Log:** Exports the full raw session output.

**Quick Commands:** Use the collapsible **`Quick`** button in the interactive terminal toolbar to send common Redis inspection commands immediately with one tap (disabled during hidden password prompts).

## Reading the Output
- **`PONG`:** The server is reachable and accepting commands.
- **`NOAUTH`:** Authentication is required; provide the password in the form.
- **`WRONGPASS`:** The ACL username or password was rejected.
- **`Could not connect to Redis`:** Host is unreachable or port `6379` is closed/firewalled.
- **`redis_version`:** Exact server version for checking known lab weaknesses.
