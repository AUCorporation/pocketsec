# socat

## Overview
`socat` is a multipurpose bidirectional network relay supporting TCP, UDP, and TLS connections, listeners, and port forwarding. PocketSec exposes a **structured network-only** interface so you can build reliable lab relays without risking command injection.

## Key Flags
- **`mode` (Relay Mode):** Choose one of `tcp_connect`, `tcp_listen`, `tls_connect`, `udp_connect`, or `tcp_forward`.
- **`host` / `port`:** Target host and port (or local listening port in `tcp_listen` / `tcp_forward`).
- **`forward_host` / `forward_port`:** Destination host and port when using `tcp_forward`.
- **`reuseaddr`:** Allows quick rebinding of the listening port after closing a session (default **ON**).
- **`tls_no_verify`:** Sets `verify=0` in `tls_connect` mode for self-signed lab certificates.
- **`-d` (Debug Logging):** Prints connection state and relay diagnostics.

## Common CTF Scenarios

### 1. TCP Listener (4444)
Matches preset: **TCP Listener (4444)** (`mode: tcp_listen`, port `4444`, `reuseaddr`, `-d`)

Opens a local TCP listener on port `4444` for authorized lab exercises.

```sh
socat -d - TCP-LISTEN:4444,reuseaddr
```

### 2. TLS Connect (443)
Matches preset: **TLS Connect (443)** (`mode: tls_connect`, port `443`, `verify=1`)

Opens an encrypted interactive TLS connection to a remote service on port `443`.

```sh
socat - OPENSSL:10.10.10.10:443,verify=1
```

### 3. TCP Port Forward (8080 -> 80)
Matches preset: **TCP Port Forward (8080 -> 80)** (`mode: tcp_forward`, `8080` -> `127.0.0.1:80`, `reuseaddr`)

Forwards incoming TCP connections on local port `8080` to `127.0.0.1:80`.

```sh
socat TCP-LISTEN:8080,reuseaddr,fork TCP:127.0.0.1:80
```

## Interactive Terminal & Safety Policy

- **Command-Execution Block:** PocketSec strictly enforces network-only `socat` address specs. Any `EXEC:`, `SYSTEM:`, `SHELL:`, `exec=`, `system=`, or `shell=` directive (or shell metacharacter) is unconditionally rejected before launch.
- **Interactive Terminal Mode:** Connects stdin/stdout directly to a live PTY for interactive banner checks, TLS services, or listeners.
- **Clean Disconnect:** Use `Ctrl+C` (`^C`) or `Ctrl+D` (`^D`) to close the relay cleanly.

**Quick Commands:** Use the collapsible **`Quick`** button in the interactive terminal toolbar to run common shell orientation commands (`id`, `uname -a`, `pwd`, `ls -la`, `export TERM=xterm`) with one tap.

## Reading the Output
- **`listening on`:** `socat` bound the local port and is waiting for connections.
- **`Connection refused`:** The remote host replied, but no service is listening on that port.
- **`Address already in use`:** The local port is occupied; pick another port or keep `reuseaddr` enabled.
- **`SSL_connect`:** TLS handshake or certificate error; enable `tls_no_verify` only on trusted self-signed labs.
