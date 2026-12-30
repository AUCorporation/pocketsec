# SQLite3

## Overview
SQLite3 (`sqlite3`) is a lightweight CLI inspector for local SQLite databases (`.db`, `.sqlite`, `.sqlite3`). In mobile forensics and CTF challenges, apps often store tokens, messages, or cached configuration inside SQLite files.

Tap **Pick File** to import a database from your device; PocketSec stages it as an auto-cleaned temporary copy under `/work/.ephemeral/`.

## Key Flags
- **`-readonly` (Read-Only Mode):** Default **ON** in PocketSec so accidental queries cannot modify your database copy.
- **`-column` (Column Mode):** Formats rows into aligned columns for easier reading on narrow screens.
- **`-header` (Show Headers):** Prints column names above query results.
- **`<file>` (Positional):** Path to the SQLite database file to open.
- **`<query>` (Positional, Optional):** Single SQL statement or dot command (such as `.tables` or `.schema`) to execute and exit.

## Common CTF Scenarios

### 1. List Tables (Read-Only)
Matches preset: **List Tables (Read-Only)** (`-readonly`, query `.tables`)

Opens the database safely in read-only mode and lists all table names.

```sh
sqlite3 -readonly /work/.ephemeral/app.db ".tables"
```

### 2. Inspect Schema (Read-Only)
Matches preset: **Inspect Schema (Read-Only)** (`-readonly -column -header`, query `.schema`)

Displays `CREATE TABLE` definitions to reveal column names, types, and relationships.

```sh
sqlite3 -readonly -column -header /work/.ephemeral/app.db ".schema"
```

## Interactive Terminal & Visual Explorer

- **Safety Isolation (`-readonly`):** Keep **Read-Only Mode** enabled during analysis so writes are blocked by SQLite itself.
- **Explorer Mode:** Switch between **Explorer** and **Raw Output** to browse **Tables** → **Columns** → bounded read-only row previews without writing SQL by hand. **Save Log** always exports the full raw output.
- **Interactive Terminal Mode:** Opens a live `sqlite>` PTY prompt for ad-hoc queries (`.tables`, `.schema`, `.headers on`, `.mode column`, `.databases`, `.quit`).

**Quick Commands:** Use the collapsible **`Quick`** button in the interactive terminal toolbar to run common dot commands immediately with one tap.

## Reading the Output
- **`CREATE TABLE`:** Reveals the schema, column names, and constraints for a table.
- **`attempt to write a readonly database`:** Confirms `-readonly` blocked an accidental write.
- **`file is not a database`:** The file is not a valid SQLite database or may be encrypted.
- **`Error: in prepare`:** Check the SQL syntax or verify the table name with `.tables`.
