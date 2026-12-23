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

## Reading the Output
- **`Access denied`:** Username or password was rejected by the database server.
- **`Can't connect to server`:** Host is unreachable or port `3306` is closed/filtered.
- **`TLS/SSL error`:** The server certificate could not be verified—retry with `--skip-ssl`.
