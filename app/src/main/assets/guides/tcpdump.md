# tcpdump

## Overview
tcpdump (`tcpdump`) is a lightweight command-line packet analyzer. PocketSec supports both **rootless offline `.pcap` inspection** (via `-r` and the SAF file picker) and **rooted live interface capture** (via `-i`, locked on non-root devices).

Tap **Pick File** on **PCAP File Path** to import an auto-cleaned temporary copy under `/work/.ephemeral/`.

## Key Flags
- **`-r <file>` (PCAP File Path):** Reads packets from an offline `.pcap`/`.pcapng` capture without requiring root (conflicts with live-capture options).
- **`-i <iface>` (Capture Interface, ROOT):** Live packet capture interface such as `any` or `wlan0` (conflicts with `-r`; **high resource impact**).
- **`-p` (No Promiscuous Mode, ROOT):** Disables promiscuous mode during live capture.
- **`-s <bytes>` (Snapshot Length, ROOT):** Maximum bytes captured per packet (`0` or `65535` for full payloads; **high resource impact**).
- **`-n` (Numeric Output):** Disables reverse DNS lookups for faster, cleaner output (enabled by default).
- **`-c <count>` (Packet Count Limit):** Stops after reading or capturing a fixed number of packets (default `50`).
- **`-v` (Verbose):** Displays extra header fields such as TTL, ID, and checksum status.
- **`-A` / `-X` (Payload Dump):** Prints packet payloads in ASCII (`-A`) or Hex + ASCII (`-X`); mutually exclusive.
- **`[bpf_filter]` (Positional):** Optional Berkeley Packet Filter expression such as `tcp port 80` or `icmp`.

## Common CTF Scenarios

### 1. PCAP Summary (50 pkts)
Matches preset: **PCAP Summary (50 pkts)** (`-n -c 50`)

Quickly summarizes the first 50 packets in an imported `.pcap` capture without root.

```sh
tcpdump -r /work/capture.pcap -n -c 50
```

### 2. PCAP HTTP ASCII Dump
Matches preset: **PCAP HTTP ASCII Dump** (`-n -c 50 -A "tcp port 80"`)

Filters an offline capture to port `80` and prints plaintext HTTP requests and responses.

```sh
tcpdump -r /work/capture.pcap -n -c 50 -A tcp port 80
```

### 3. Live Capture (Root)
Matches preset: **Live Capture (Root)** (`-i any -n -c 50`)

Captures 50 live packets across all interfaces on rooted devices only.

```sh
tcpdump -i any -n -c 50
```

## Reading the Output
- **`Flags [S]`:** TCP SYN packet initiating a new connection.
- **`HTTP/`:** Plaintext HTTP request or response found in the packet payload.
- **`packets captured`:** Exit summary confirming how many packets were processed.
- **`permission denied`:** Live capture requires ROOT privileges—switch to `-r` to analyze a `.pcap` file rootlessly.
