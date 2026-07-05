#!/usr/bin/env python3
"""
Basic Network Sniffer
CodeAlpha Cyber Security Internship - Task 1

Captures live network packets and displays source/destination IPs,
protocol, ports, and payload data. Built with scapy.

Run with admin/root privileges:
    Linux/Mac:  sudo python3 sniffer.py
    Windows:    run terminal as Administrator (requires Npcap installed)
"""

import argparse
import datetime
import sys

from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw, get_if_list

# Map protocol numbers to friendly names for the summary line
PROTOCOL_NAMES = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
}


def get_payload_preview(packet, max_bytes=64):
    """Return a printable preview of the raw payload, if any."""
    if not packet.haslayer(Raw):
        return None

    raw_bytes = bytes(packet[Raw].load)
    snippet = raw_bytes[:max_bytes]

    # Try to show it as readable text; fall back to hex for binary data
    try:
        text = snippet.decode("utf-8")
        if text.isprintable() or "\n" in text:
            preview = text
        else:
            raise UnicodeDecodeError("utf-8", b"", 0, 1, "not printable")
    except (UnicodeDecodeError, AttributeError):
        preview = snippet.hex(" ")

    suffix = "..." if len(raw_bytes) > max_bytes else ""
    return preview + suffix


def process_packet(packet):
    """Callback invoked for every captured packet."""
    if not packet.haslayer(IP):
        return  # skip non-IP traffic (ARP, etc.) for this basic version

    ip_layer = packet[IP]
    timestamp = datetime.datetime.now().strftime("%H:%M:%S")
    proto_num = ip_layer.proto
    proto_name = PROTOCOL_NAMES.get(proto_num, f"OTHER({proto_num})")

    src = ip_layer.src
    dst = ip_layer.dst
    src_port = dst_port = None

    if packet.haslayer(TCP):
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
        flags = packet[TCP].flags
        extra = f"flags={flags}"
    elif packet.haslayer(UDP):
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport
        extra = ""
    elif packet.haslayer(ICMP):
        extra = f"type={packet[ICMP].type} code={packet[ICMP].code}"
    else:
        extra = ""

    # --- Print summary line ---
    port_info = f"{src}:{src_port} -> {dst}:{dst_port}" if src_port else f"{src} -> {dst}"
    size = len(packet)
    print(f"[{timestamp}] {proto_name:<6} {port_info:<38} len={size:<5} {extra}")

    # --- Print payload preview, if present ---
    payload = get_payload_preview(packet)
    if payload:
        indented = "\n".join("        " + line for line in payload.splitlines() or [payload])
        print(f"    Payload:\n{indented}")


def list_interfaces():
    print("Available interfaces:")
    for iface in get_if_list():
        print(f"  - {iface}")


def main():
    parser = argparse.ArgumentParser(description="Basic Python network sniffer using scapy.")
    parser.add_argument("-i", "--iface", help="Network interface to sniff on (default: scapy auto-selects)")
    parser.add_argument("-c", "--count", type=int, default=0, help="Number of packets to capture (0 = infinite, stop with Ctrl+C)")
    parser.add_argument("-f", "--filter", dest="bpf_filter", default="ip", help="BPF filter, e.g. 'tcp port 80' (default: 'ip')")
    parser.add_argument("--list-interfaces", action="store_true", help="List available network interfaces and exit")
    args = parser.parse_args()

    if args.list_interfaces:
        list_interfaces()
        sys.exit(0)

    print("=" * 70)
    print(" Basic Network Sniffer — starting capture")
    print(f" Interface : {args.iface or 'auto'}")
    print(f" Filter    : {args.bpf_filter}")
    print(f" Count     : {'unlimited (Ctrl+C to stop)' if args.count == 0 else args.count}")
    print("=" * 70)

    try:
        sniff(
            iface=args.iface,
            filter=args.bpf_filter,
            prn=process_packet,
            count=args.count,
            store=False,
        )
    except PermissionError:
        print("\n[!] Permission denied. Run this script with sudo/admin privileges.")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n[!] Capture stopped by user.")
        sys.exit(0)
    except OSError as e:
        print(f"\n[!] OS error while sniffing: {e}")
        print("    Tip: use --list-interfaces to see valid interface names.")
        sys.exit(1)


if __name__ == "__main__":
    main()
