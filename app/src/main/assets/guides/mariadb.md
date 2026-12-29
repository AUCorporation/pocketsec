# MariaDB Client

## Overview
The `mariadb` CLI client connects to MariaDB and MySQL servers. In CTF labs, it is useful when you discover database credentials in a config file or exposed port `3306`.

## Key Flags
- **`-h <host>` (Host):** IP address or hostname of the database server.
- **`-P <port>` (Port):** TCP port (default is `3306`).
- **`-u <user>` (Username):** Database username.
- **`-D <db>` (Database):** Optional database name to select immediately after login.
- **`--skip-ssl` (Skip SSL):** Disables TLS verification for legacy lab instances with self-signed certificates.

## Common CTF Scenarios

### 1. Root Lab Login
Matches preset: **Root Lab Login** (`-u root -P 3306 --skip-ssl`)

Connects as `root` on port `3306` while bypassing TLS errors common on older CTF machines.

```sh
mariadb -h 10.10.10.10 -P 3306 -u root --skip-ssl
```

### 2. Standard Port 3306
Matches preset: **Standard Port 3306** (`-P 3306`)

Connects using default TLS settings on port `3306` with your chosen username.

```sh
mariadb -h 10.10.10.10 -P 3306 -u appuser
```

## Interactive Terminal & Visual Explorer

PocketSec handles credentials safely and lets you inspect MariaDB/MySQL servers in three ways:

- **Ephemeral Credentials:** Passwords entered in PocketSec are written only to an owner-only (`0600`) temporary `--defaults-extra-file` under `/tmp` and deleted immediately after the command exits. Passwords are never placed in CLI arguments, command previews, or saved logs.
- **Explorer Mode:** Browse step by step through **Databases** → **Tables** → **Columns** → read-only **`LIMIT 50` preview** cards without writing SQL manually.
- **Raw Output:** View the full unmodified client output; **Save Log** always exports the complete raw log.
- **Interactive Terminal Mode:** Suppresses the one-shot `-e` query option and opens a live `mariadb` PTY prompt for ad-hoc queries.

### Core Interactive Session Commands
- **`SHOW DATABASES;`:** Lists available databases on the server.
- **`USE <db>;`:** Selects a database as the active schema.
- **`SHOW TABLES;`:** Lists tables inside the active database.
- **`SHOW COLUMNS FROM <table>;`:** Shows column names, types, and keys for a table.
- **`SELECT * FROM <table> LIMIT 20;`:** Previews the first 20 rows safely.
- **`exit` or `\q`:** Closes the interactive MariaDB session cleanly.

**Quick Commands:** Use the collapsible **`Quick`** button in the interactive terminal toolbar to run frequent SQL statements immediately or pre-fill templates such as `USE ` (disabled automatically during hidden password prompts).

## Reading the Output
- **`Access denied`:** Username or password was rejected by the database server.
- **`Can't connect to server`:** Host is unreachable or port `3306` is closed/filtered.
- **`TLS/SSL error`:** The server certificate could not be verified—retry with `--skip-ssl`.
