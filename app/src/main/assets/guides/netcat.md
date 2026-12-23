# Netcat

## Overview
Netcat (`nc`, OpenBSD variant) is a versatile TCP/UDP networking utility often called the "Swiss Army knife" of networking. Use it to check open ports, grab service banners, test UDP endpoints, or open simple lab listeners.

## Key Flags
- **`-z` (Zero-I/O Scan):** Checks whether a port is reachable without sending application data.
- **`-l` (Listen Mode):** Listens for an incoming connection on the specified port (conflicts with `-z`).
- **`-p <port>` (Port):** Port to listen on (with `-l`) or local source port.
- **`-v` (Verbose):** Prints clear connection status messages.
- **`-u` (UDP Mode):** Switches from TCP to UDP.
- **`-w <sec>` (Timeout):** Limits how long Netcat waits for a response.

## Common CTF Scenarios

### 1. TCP Port Check
Matches preset: **TCP Port Check** (`-z -v -w 3`)

Quickly verifies whether a TCP port is accepting connections without hanging indefinitely.

```sh
nc -z -v -w 3 10.10.10.10 80
```

### 2. UDP Probe
Matches preset: **UDP Probe** (`-z -u -v -w 3`)

Tests a UDP service port with a short timeout.

```sh
nc -z -u -v -w 3 10.10.10.10 161
```

### 3. TCP Listener (4444)
Matches preset: **TCP Listener (4444)** (`-l -v -p 4444`)

Opens a local verbose TCP listener on port `4444` for authorized lab exercises.

```sh
nc -l -v -p 4444
```

## Reading the Output
- **`succeeded!`:** The target port accepted the probe and is reachable.
- **`Connection refused`:** The host is alive, but nothing is listening on that port.
- **`timed out`:** No response arrived before `-w` expired; a firewall may be dropping packets.
- **`Listening on`:** Netcat is actively waiting for an incoming connection.
