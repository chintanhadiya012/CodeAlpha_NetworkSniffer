#!/usr/bin/env python3
"""
CodeAlpha Internship - Task 1: Basic Network Sniffer
----------------------------------------------------
Captures network packets with Scapy and prints useful details:
source/destination IPs, protocol, ports, TCP flags, DNS queries and payload.

Run with administrator/root privileges. Use only on networks you own
or have permission to monitor.
"""

import argparse
from collections import Counter
from datetime import datetime

from scapy.all import (
    ARP, DNS, DNSQR, ICMP, IP, IPv6, TCP, UDP, Raw, sniff, wrpcap,
)

protocol_count = Counter()
captured_packets = []
show_payload = False


def payload_preview(packet, limit=100):
    """Return a printable preview of the packet payload."""
    if Raw not in packet:
        return None
    data = bytes(packet[Raw].load)[:limit]
    text = "".join(chr(b) if 32 <= b < 127 else "." for b in data)
    return f"{text}  (showing {len(data)} of {len(packet[Raw].load)} bytes)"


def handle_packet(packet):
    """Called by Scapy for every captured packet."""
    captured_packets.append(packet)
    number = len(captured_packets)
    time_str = datetime.now().strftime("%H:%M:%S")

    # ---------- Network layer ----------
    if IP in packet:
        src, dst = packet[IP].src, packet[IP].dst
    elif IPv6 in packet:
        src, dst = packet[IPv6].src, packet[IPv6].dst
    elif ARP in packet:
        arp = packet[ARP]
        protocol_count["ARP"] += 1
        action = "who-has" if arp.op == 1 else "is-at"
        print(f"[{number}] {time_str} ARP {action} {arp.pdst} (from {arp.psrc})")
        return
    else:
        protocol_count["Other"] += 1
        print(f"[{number}] {time_str} Other: {packet.summary()}")
        return

    # ---------- Transport layer ----------
    proto, extra = "Other", ""
    if TCP in packet:
        proto = "TCP"
        extra = (f"{packet[TCP].sport} -> {packet[TCP].dport} "
                 f"flags={packet[TCP].flags}")
    elif UDP in packet:
        proto = "UDP"
        extra = f"{packet[UDP].sport} -> {packet[UDP].dport}"
    elif ICMP in packet:
        proto = "ICMP"
        extra = f"type={packet[ICMP].type} code={packet[ICMP].code}"

    # ---------- Application layer hints ----------
    if packet.haslayer(DNSQR) and packet.haslayer(DNS) and packet[DNS].qr == 0:
        proto = "DNS"
        extra += f" query={packet[DNSQR].qname.decode(errors='ignore')}"
    elif proto == "TCP" and 80 in (packet[TCP].sport, packet[TCP].dport):
        proto = "HTTP"
    elif proto == "TCP" and 443 in (packet[TCP].sport, packet[TCP].dport):
        proto = "HTTPS (encrypted)"

    protocol_count[proto] += 1
    print(f"[{number}] {time_str} {proto:<17} {src} -> {dst}  {extra}  "
          f"len={len(packet)}")

    if show_payload:
        preview = payload_preview(packet)
        if preview:
            print(f"      payload: {preview}")


def print_summary():
    print("\n" + "=" * 50)
    print(f"Capture finished. Total packets: {len(captured_packets)}")
    for proto, count in protocol_count.most_common():
        print(f"  {proto:<20} {count}")
    print("=" * 50)


def main():
    global show_payload

    parser = argparse.ArgumentParser(description="Basic Network Sniffer")
    parser.add_argument("-i", "--interface", help="interface to sniff on")
    parser.add_argument("-c", "--count", type=int, default=0,
                        help="number of packets to capture (0 = until Ctrl+C)")
    parser.add_argument("-f", "--filter", default="",
                        help='BPF filter, e.g. "tcp port 80" or "udp"')
    parser.add_argument("-o", "--output",
                        help="save captured packets to a .pcap file")
    parser.add_argument("-p", "--payload", action="store_true",
                        help="show a preview of packet payloads")
    args = parser.parse_args()
    show_payload = args.payload

    print("Starting sniffer... press Ctrl+C to stop.\n")
    try:
        sniff(iface=args.interface, filter=args.filter or None,
              prn=handle_packet, count=args.count, store=False)
    except PermissionError:
        print("Permission denied. Run as Administrator (Windows) "
              "or with sudo (Linux/macOS).")
        return
    except KeyboardInterrupt:
        pass

    print_summary()
    if args.output and captured_packets:
        wrpcap(args.output, captured_packets)
        print(f"Saved capture to {args.output} (open it in Wireshark)")


if __name__ == "__main__":
    main()
