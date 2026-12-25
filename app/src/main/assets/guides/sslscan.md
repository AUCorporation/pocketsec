# sslscan

## Overview
sslscan (`sslscan`) is a fast, lightweight TLS/SSL auditor that checks supported protocol versions, cipher suites, downgrade protection, and X.509 certificates. It runs completely rootless and produces concise text output suited for mobile screens.

## Key Flags
- **`[host[:port]]` (Positional):** Target hostname or IP with an optional `:port` (defaults to `443`).
- **`--ipv4` (Force IPv4):** Prevents IPv6 fallback errors on IPv4-only mobile networks.
- **`--show-certificate` (Certificate Details):** Prints full X.509 subject, issuer, SANs, and expiration dates.
- **`--no-colour` (Plain Text):** Disables ANSI color escape codes (enabled by default in PocketSec).
- **`--no-fallback` (Skip TLS_FALLBACK_SCSV):** Omits the downgrade-protection check.
- **`--show-sigs` (Signature Algorithms):** Lists supported TLS signature algorithms.
- **`--connect-timeout=<sec>` (Connect Timeout):** TCP connect timeout in seconds. `sslscan` requires `=` between the flag and value.
- **`--starttls-<proto>` (STARTTLS):** Negotiates TLS on plain protocols (`smtp`, `imap`, `pop3`, `ftp`, `ldap`, `mysql`).

## Common CTF Scenarios

### 1. Quick TLS Audit
Matches preset: **Quick TLS Audit** (`--no-colour --connect-timeout=5`)

Checks supported TLS versions and cipher strength on port `443`.

```sh
sslscan --no-colour --connect-timeout=5 example.com:443
```

### 2. Certificate & Signatures
Matches preset: **Certificate & Signatures** (`--no-colour --show-certificate --show-sigs --connect-timeout=5`)

Inspects the full certificate chain details and signature algorithms alongside cipher suites.

```sh
sslscan --no-colour --show-certificate --show-sigs --connect-timeout=5 example.com:443
```

## Reading the Output
- **`TLSv1.0` / `TLSv1.1`:** Deprecated protocol versions that should be reported as weak TLS configurations.
- **`TLSv1.3`:** Modern TLS protocol supported by the endpoint.
- **`Preferred`:** Cipher suite chosen first by the server during negotiation.
