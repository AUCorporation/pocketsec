# sqlmap

## Overview
sqlmap automates detection and enumeration of SQL injection vulnerabilities in web applications. Only run sqlmap against authorized CTF labs or targets where you have explicit permission.

## Key Flags
- **`-u <url>` (Target URL):** Full HTTP/HTTPS URL containing query parameters to test.
- **`--batch` (Non-Interactive):** Uses default answers automatically without prompting.
- **`--dbs` (Enumerate Databases):** Lists available databases on the target DBMS.
- **`--tables` (Enumerate Tables):** Lists tables inside the current or specified database.
- **`--current-db` (Current Database):** Retrieves the database name used by the web app.
- **`--level <1-5>` (Test Depth):** Increases the number of parameters and headers tested (`1` default).
- **`--risk <1-3>` (Payload Risk):** Adds heavier payloads (**high resource impact** at higher levels).
- **`--dump-all` (Dump All):** Exports all accessible tables (**high resource impact**).
- **`--random-agent` (Random User-Agent):** Replaces sqlmap's default HTTP `User-Agent` string with a randomly chosen browser header, useful against labs with basic User-Agent or WAF filtering.
- **`--timeout <sec>` (Socket Timeout):** Sets how many seconds to wait before aborting an HTTP connection (`5–120` is recommended on higher-latency mobile networks to avoid false timeouts).

> **Tip:** Both `--random-agent` and `--timeout` are optional and off/blank by default. Enable `--random-agent` if requests are immediately blocked with HTTP 403, and set `--timeout` (e.g., `30`–`60`) if connections drop over cellular or VPN links.

## Common CTF Scenarios

### 1. Enumerate Databases
Matches preset: **Enumerate Databases** (`--batch --dbs --level 1`)

Fast non-interactive scan to confirm SQL injection and list database names.

```sh
sqlmap -u "http://10.10.10.10/item.php?id=1" --batch --dbs --level 1
```

### 2. Current DB & Tables
Matches preset: **Current DB & Tables** (`--batch --current-db --tables`)

Identifies the active database and enumerates its tables.

```sh
sqlmap -u "http://10.10.10.10/item.php?id=1" --batch --current-db --tables
```

### 3. Level 3 Injection Check
Matches preset: **Level 3 Injection Check** (`--batch --dbs --level 3`)

Broadens tests to include additional HTTP headers and cookies when level 1 finds nothing.

```sh
sqlmap -u "http://10.10.10.10/item.php?id=1" --batch --dbs --level 3
```

## Guided Explorer Mode

Use the output view toggle to switch between **Explorer** (**Guided Explorer**) and **Raw Output** for a safer, step-by-step database workflow instead of typing flags by hand or dumping everything at once:

1. **Databases:** Run discovery to list available database names.
2. **Tables:** Select a database to enumerate its tables (`-D <db> --tables`).
3. **Columns:** Select a table to inspect its column names (`-D <db> -T <table> --columns`).
4. **Bounded Preview:** Fetch only the **first 20 rows** (`--dump --start 1 --stop 20`) to verify findings without overwhelming device storage or the target.

Each step runs non-interactively (`--batch`) on top of your form's target URL and options. Only use Guided Explorer against authorized CTF labs or targets where you have explicit permission to test. Switch to **Raw Output** anytime to inspect full payload details and DBMS diagnostics.

## Reading the Output
- **`is vulnerable`:** sqlmap confirmed a parameter responds to SQL injection payloads.
- **`back-end DBMS:`:** Identifies the database engine (MySQL, PostgreSQL, SQLite, etc.).
- **`available databases`:** Lists database names discovered on the server.
- **`does not seem to be injectable`:** No injection detected at the current level/risk.
