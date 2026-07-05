# Basic Network Sniffer
**CodeAlpha Cyber Security Internship — Task 1**

A Python packet sniffer built with `scapy` that captures live network traffic and displays source/destination IPs, protocol, ports, and payload data.

## Setup

```bash
pip install scapy
```

- **Windows**: also install [Npcap](https://npcap.com/) (check "WinPcap API-compatible mode" during install).
- **Linux**: scapy uses raw sockets, no extra driver needed, but you need root.
- **Mac**: same as Linux, run with `sudo`.

## Usage

Run as admin/root (raw sockets require elevated privileges):

```bash
sudo python3 sniffer.py
```

### Options

| Flag | Description |
|---|---|
| `-i / --iface` | Interface to sniff on (e.g. `eth0`, `Wi-Fi`). Default: auto |
| `-c / --count` | Number of packets to capture. Default: 0 (unlimited, Ctrl+C to stop) |
| `-f / --filter` | BPF filter string. Default: `"ip"` |
| `--list-interfaces` | Print available interfaces and exit |

### Examples

```bash
# See your interface names first
sudo python3 sniffer.py --list-interfaces

# Capture 20 packets on a specific interface
sudo python3 sniffer.py -i eth0 -c 20

# Only capture HTTP traffic
sudo python3 sniffer.py -f "tcp port 80"

# Only DNS traffic
sudo python3 sniffer.py -f "udp port 53"
```

## What it does

- Sniffs live packets with `scapy.sniff()`
- Filters to IP traffic (TCP / UDP / ICMP)
- For each packet, prints:
  - Timestamp
  - Protocol (TCP/UDP/ICMP)
  - Source IP:port → Destination IP:port
  - Packet length
  - TCP flags / ICMP type-code where relevant
  - A preview of the raw payload (text if printable, otherwise hex)

## Sample output

```
[14:32:10] TCP    192.168.1.5:52344 -> 142.250.183.14:443     len=66    flags=S
[14:32:10] UDP    192.168.1.5:58221 -> 8.8.8.8:53              len=71
    Payload:
        3f a1 01 00 00 01 00 00 00 00 00 00 07 65 78 61 6d 70 6c 65 03 63 6f 6d
[14:32:11] TCP    192.168.1.5:443 -> 192.168.1.5:52344         len=1500  flags=PA
    Payload:
        GET / HTTP/1.1
        Host: example.com
```

## Notes / talking points for your report

- Packet sniffing works because network cards can be put into **promiscuous mode**, letting them read frames not addressed to them.
- IP header tells you **who's talking to whom**; TCP/UDP headers tell you **which service/port**; the payload is the **actual data**.
- TCP flags (SYN, ACK, PSH, FIN, RST) reveal connection state — e.g. a lone `S` flag is a new connection attempt (handshake start).
- Sniffers only see plaintext payloads for unencrypted protocols (HTTP, DNS, Telnet). HTTPS/TLS traffic shows encrypted bytes, not readable content — worth mentioning to show you understand *why* that matters for security.
- Legal note: only sniff on networks/devices you own or have explicit permission to monitor.
