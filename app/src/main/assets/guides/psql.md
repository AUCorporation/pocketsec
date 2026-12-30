# PostgreSQL (psql)

## Overview
`psql` is the official PostgreSQL command-line client for connecting to authorized PostgreSQL database servers (default TCP port `5432`). Use it in CTF labs when you recover database credentials or discover an exposed PostgreSQL service.

## Key Flags
- **`-h <host>` (Host):** IP address or hostname of the PostgreSQL server.
- **`-p <port>` (Port):** TCP port (default `5432`).
- **`-U <user>` (Username):** PostgreSQL role/username.
- **`-d <db>` (Database):** Optional database name to connect to immediately.
- **`-c <cmd>` (Command):** Optional single SQL statement to run in standard mode (bypassed in Interactive Terminal Mode).

## Common CTF Scenarios

### 1. Standard Port 5432
Matches preset: **Standard Port 5432** (`-p 5432 -U postgres -d postgres`)

Connects as `postgres` to the default database on port `5432`.

```sh
psql -h 10.10.10.10 -p 5432 -U postgres -d postgres
```

### 2. Check Server Version
Matches preset: **Check Server Version** (`-p 5432 -U postgres -d postgres -c "SELECT version()"`)

Runs a quick non-interactive version check against an authorized lab server.

```sh
psql -h 10.10.10.10 -p 5432 -U postgres -d postgres -c "SELECT version()"
```

## Interactive Terminal & Visual Explorer

- **Ephemeral Credentials (`0600 PGPASSFILE`):** Passwords entered in PocketSec are written only to an owner-only (`0600`) temporary `PGPASSFILE` that is deleted immediately after execution. Passwords are never placed in CLI arguments, previews, or saved logs.
- **Explorer Mode:** Switch between **Explorer** and **Raw Output** to browse **Databases** → **Tables** → **Columns** → bounded read-only row previews. **Save Log** always saves the full raw output.
- **Interactive Terminal Mode:** Suppresses `-c` and opens a live `psql` PTY session (`\l` databases, `\dt` tables, `\d <table>` schema, `\dn` schemas, `\conninfo`, `\q`).

**Quick Commands:** Use the collapsible **`Quick`** button in the interactive terminal toolbar to run meta-commands immediately or pre-fill templates such as `\d ` (disabled during hidden password prompts).

## Reading the Output
- **`FATAL:`:** The server rejected the connection, role, or database; read the detail right after it.
- **`password authentication failed`:** Check the role name and password.
- **`could not connect to server`:** Host is unreachable or port `5432` is closed/firewalled.
- **`PostgreSQL`:** Confirms the server banner and exact engine version.
