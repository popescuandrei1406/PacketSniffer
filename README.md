# Packet Sniffer

An educational multi-level network packet analyzer written in C using the libpcap library. This repository traces a progressive path from basic raw socket capture to complex protocol parsing, security anomaly detection, and an interactive CLI dashboard (TUI).

## Project Structure

```
PacketSniffer/
├── nivel1-basic/          - Basic packet capture (TCP/UDP/ICMP) and layer header offsets
│   ├── sniffer.c
│   └── sniffer
├── nivel2-filters/        - Client-side packet filters (IP, port, protocols) and runtime stats
│   ├── sniffer.c
│   └── sniffer
├── nivel3-pcap/           - Saving captures to standard PCAP files and parsing offline dumps
│   ├── sniffer.c
│   ├── capture.pcap       - Sample packet capture for offline testing
│   └── sniffer
├── nivel4-analysis/       - Basic intrusion detection: alerting on port scans and DNS tunneling
│   ├── sniffer.c
│   └── sniffer
└── nivel5-tui/            - High-performance, rate-limited terminal dashboard (TUI)
    ├── sniffer.c
    └── sniffer
```

## Security Analysis and Features

This project includes fundamental security analysis capabilities:
- **Port Scan Detection**: Tracks unique destination ports hit by a single host within a timed sliding window. If it crosses the threshold, a port scan alert is triggered.
- **DNS Tunneling Detection**: Identifies unusually large DNS packets (payload > 200 bytes) which are typical of data exfiltration over DNS.
- **Suspicious Port Detection**: Flags traffic routed to common backdoor or shell ports (e.g. 1337, 4444, 31337).

---

## Mitigations and Level Specifications

| Level | Filter Engine | PCAP Read/Write | Threat Detection | User Interface |
|-------|---------------|-----------------|------------------|----------------|
| Level 1 | None | None | None | Standard Stdout |
| Level 2 | IP / Port / Protocol | None | None | Stdout + Final Stats |
| Level 3 | None | Read and Write | None | Stdout + PCAP Output |
| Level 4 | None | None | Port Scan, DNS Tunnel | Highlighted Terminal Alerts |
| Level 5 | None | Read Offline | Port Scan, DNS Tunnel | Rate-limited TUI Dashboard |

---

## Lab Setup and Installation

### Prerequisites
To compile and run this packet sniffer, you must install the pcap library:
```bash
# Ubuntu/Debian
sudo apt-get update
sudo apt-get install libpcap-dev
```

### Compilation
Compile the source code inside any level folder by linking the `pcap` library:
```bash
gcc -o sniffer sniffer.c -lpcap
```

### Running the Sniffer
Capturing live packets requires administrative (root) privileges to open network sockets in promiscuous mode:
```bash
# Live packet capture (default interface is eth0)
sudo ./sniffer -i eth0

# Read and analyze packets from a saved PCAP dump (does not require sudo)
./sniffer -r capture.pcap
```

---

## Level Details and Options

### Level 1 - Basic Capture
Parses Ethernet (14-byte offset), IP, TCP, and UDP headers. Converts binary network addresses to human-readable format.
- Run: `sudo ./sniffer eth0`

### Level 2 - CommandLine Filtering
Supports CLI switches to narrow down captures:
- Filter by IP: `sudo ./sniffer eth0 -ip 8.8.8.8`
- Filter by Port: `sudo ./sniffer eth0 -port 443`
- Filter Protocol (TCP/UDP/ICMP): `sudo ./sniffer eth0 -tcp`
- Filter Protocol Port (HTTP/HTTPS/DNS): `sudo ./sniffer eth0 -https`

### Level 3 - PCAP File Integration
Writes all captured live traffic to a `.pcap` output file, which can be loaded into Wireshark. It can also read and print packets from any standard `.pcap` file offline.
- Save capture: `sudo ./sniffer -i eth0 -w dump.pcap`
- Read offline: `./sniffer -r capture.pcap`

### Level 4 - Threat Analysis
Scans traffic in real-time for security anomalies. Highlights TCP SYN scans, suspicious backdoor port connections, and potential DNS tunneling.

### Level 5 - Interactive TUI Dashboard
Displays a real-time terminal dashboard with:
- **General Stats**: Packet counts, throughput (MB), and security alert counts.
- **Protocol Grid**: Real-time counters for TCP, UDP, ICMP, HTTP, HTTPS, DNS, SSH, and NTP.
- **Live Feed**: A scrollable history of captured packets, color-coded by protocol.
- **Top Hosts**: A dynamically sorted bar chart of the top network talkers.
- **Flicker-Free Engine**: Employs millisecond rate-limiting (maximum 10 redraws per second) and console cursor management to ensure smooth terminal rendering.

---

## Technical Concept Notes

- **Network Byte Order**: Network protocols use Big-Endian byte ordering. The sniffer uses `ntohs()` (Network to Host Short) and `ntohl()` (Network to Host Long) to parse ports and lengths correctly on Little-Endian x86_64 CPUs.
- **Terminal Control**: The TUI version hides the blinking cursor (`\033[?25l`) and uses `\033[H` (cursor home) to overwrite lines. Trailing characters are cleaned using `\033[K` (clear line) rather than full screen clears to prevent flickering.

---

*Author: Popescu Robert-Andrei | Polytechnic University of Bucharest*
*Educational Purposes Only*
