# CodeAlpha_NetworkSniffer

Basic network sniffer built in Python with Scapy for the CodeAlpha Cyber Security Internship (Task 1).

## Features
- Captures live packets on any network interface
- Shows source/destination IP, protocol (TCP, UDP, ICMP, ARP, DNS, HTTP/HTTPS), ports and TCP flags
- Displays DNS queries and an optional payload preview
- BPF filters (e.g. `tcp port 80`)
- Protocol summary at the end
- Saves captures to a `.pcap` file for Wireshark

## Setup
```bash
pip install -r requirements.txt
```
- **Windows:** also install [Npcap](https://npcap.com) and run the terminal as Administrator
- **Linux/macOS:** run with `sudo`

## Usage
```bash
sudo python sniffer.py                       # capture until Ctrl+C
sudo python sniffer.py -c 20                 # capture 20 packets
sudo python sniffer.py -f "tcp port 80" -p   # HTTP only, with payload preview
sudo python sniffer.py -f "udp port 53"      # DNS only
sudo python sniffer.py -i eth0 -o out.pcap   # pick interface, save to file
```

## Example output
```
[1] 14:02:11 DNS               192.168.1.5 -> 8.8.8.8  53012 -> 53 query=example.com.  len=72
[2] 14:02:11 TCP               192.168.1.5 -> 93.184.216.34  51544 -> 80 flags=S  len=66
```

## How it works
Packets are layered like an onion: Ethernet -> IP -> TCP/UDP -> application data.
Scapy parses each layer, and the script reads the fields from each one.
HTTPS payloads are encrypted, so only HTTP (port 80) shows readable content.

## Disclaimer
For educational use only. Capture traffic only on networks you own or have permission to monitor.
