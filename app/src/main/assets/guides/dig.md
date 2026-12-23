# Dig

## Overview
Dig (Domain Information Groper) is a flexible DNS lookup tool from `bind-tools`. It lets you query DNS servers directly for hostnames, mail exchangers, nameservers, TXT records, and reverse IP lookups.

## Key Flags
- **`-t <type>` (Record Type):** Requests a specific DNS record such as `A`, `AAAA`, `MX`, `NS`, `TXT`, `CNAME`, or `SOA`.
- **`-x` (Reverse Lookup):** Queries PTR records to map an IP address back to a hostname.
- **`-p <port>` (DNS Port):** Connects to a non-standard DNS port instead of `53`.
- **`-4` (IPv4 Only):** Forces DNS queries over IPv4.
- **`-6` (IPv6 Only):** Forces DNS queries over IPv6.

## Common CTF Scenarios

### 1. TXT Record Check
Matches preset: **TXT Record Check** (`-t TXT`)

Checks TXT records where CTF challenges often hide verification tokens, flags, or SPF hints.

```sh
dig -t TXT target.local
```

### 2. Nameserver Lookup
Matches preset: **Nameserver Lookup** (`-t NS`)

Finds authoritative nameservers for the target domain to understand DNS hosting and potential lab zone transfers.

```sh
dig -t NS target.local
```

### 3. Mail Server (MX) Lookup
Matches preset: **Mail Server (MX) Lookup** (`-t MX`)

Enumerates mail servers associated with a domain.

```sh
dig -t MX target.local
```

## Reading the Output
- **`NOERROR`:** The query succeeded; inspect the `ANSWER SECTION` for returned records.
- **`NXDOMAIN`:** The queried domain does not exist on the resolver.
- **`SERVFAIL`:** The resolver encountered an error while processing the query.
- **`REFUSED`:** The DNS server rejected the request due to policy or ACL rules.
- **`ANSWER SECTION`:** Contains the matched records, TTL values, and record data.
