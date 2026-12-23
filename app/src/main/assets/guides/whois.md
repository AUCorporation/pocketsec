# Whois

## Overview
Whois queries domain name and IP registration databases to retrieve ownership, registrar, nameserver, and network allocation details. It is a lightweight starting point for OSINT and confirming scope during authorized assessments.

## Key Flags
- **`-h <host>` (Whois Server):** Queries a specific WHOIS server directly instead of following automatic referrals.
- **`-p <port>` (Server Port):** Connects to a custom TCP port (default is `43`).
- **`-H` (Hide Legal Notice):** Strips lengthy disclaimer text for cleaner reading on mobile screens.
- **`--verbose` (Verbose Output):** Shows each WHOIS server contacted during the referral chain.

## Common CTF Scenarios

### 1. Quick Domain Info
Matches preset: **Quick Domain Info** (`-H`)

Returns registration data without legal boilerplate.

```sh
whois -H iana.org
```

### 2. Verbose Referral Trace
Matches preset: **Verbose Referral Trace** (`--verbose`)

Traces which registry and registrar servers answer the query when standard output is sparse.

```sh
whois --verbose iana.org
```

## Reading the Output
- **`Registrar`:** Organization managing the domain registration.
- **`Name Server`:** Authoritative DNS servers responsible for the domain.
- **`CIDR`:** The IP address block assigned to the owning organization.
- **`No match for`:** The requested domain or IP object was not found in that database.
