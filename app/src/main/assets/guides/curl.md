# cURL

## Overview
cURL is a command-line HTTP/HTTPS client for fetching web pages, calling APIs, and inspecting response headers. It is essential in web CTFs for verifying endpoints discovered by `ffuf` or `nmap`.

## Key Flags
- **`-X <method>` (HTTP Method):** Selects the HTTP verb (`GET`, `POST`, `PUT`, `DELETE`, `OPTIONS`).
- **`-i` (Include Headers):** Prints response headers above the response body.
- **`-I` (Headers Only / HEAD):** Sends a `HEAD` request to retrieve only headers (conflicts with `-i`).
- **`-L` (Follow Redirects):** Automatically follows `3xx` `Location` redirects.
- **`-v` (Verbose):** Displays TLS handshake, request headers, and response headers.
- **`-k` (Insecure TLS):** Skips certificate verification for lab targets using self-signed HTTPS certs.

## Common CTF Scenarios

### 1. Inspect Headers (HEAD)
Matches preset: **Inspect Headers (HEAD)** (`-I -L`)

Quickly checks server headers and redirect targets without downloading large bodies.

```sh
curl -I -L http://10.10.10.10/
```

### 2. Full GET with Headers
Matches preset: **Full GET with Headers** (`-X GET -i -L`)

Fetches the full page along with response headers and follows redirects.

```sh
curl -X GET -i -L http://10.10.10.10/
```

### 3. Check Allowed Methods
Matches preset: **Check Allowed Methods** (`-X OPTIONS -i -k`)

Probes which HTTP methods a server advertises while tolerating self-signed TLS certificates.

```sh
curl -X OPTIONS -i -k https://10.10.10.10/
```

## Reading the Output
- **`HTTP/1.1 200`:** Successful response containing the requested resource.
- **`Location:`:** Redirect destination returned on `301`, `302`, or `307` responses.
- **`Server:`:** Web server software banner useful for version research.
- **`Set-Cookie:`:** Session cookie assigned by the server; check for JWTs or encoded values.
