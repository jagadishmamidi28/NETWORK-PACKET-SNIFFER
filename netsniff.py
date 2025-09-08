

#!/usr/bin/env python3
import argparse
from scapy.all import sniff, wrpcap, Ether, IP, TCP, UDP, ICMP

def parse_packet(packet):
    """Parse and display details of a packet."""
    output = []

    # Ethernet Layer
    if Ether in packet:
        eth = packet[Ether]
        output.append(f"[Ether] {eth.src} -> {eth.dst} (type={hex(eth.type)})")

    # IP Layer
    if IP in packet:
        ip = packet[IP]
        output.append(f"[IP] {ip.src} -> {ip.dst} (proto={ip.proto}, ttl={ip.ttl})")

    # TCP Layer
    if TCP in packet:
        tcp = packet[TCP]
        output.append(f"[TCP] {tcp.sport} -> {tcp.dport} (flags={tcp.flags})")

    # UDP Layer
    elif UDP in packet:
        udp = packet[UDP]
        output.append(f"[UDP] {udp.sport} -> {udp.dport}")

    # ICMP Layer
    elif ICMP in packet:
        icmp = packet[ICMP]
        output.append(f"[ICMP] type={icmp.type} code={icmp.code}")

    return " | ".join(output)

def packet_callback(packet):
    """Callback for each captured packet."""
    parsed = parse_packet(packet)
    if parsed:
        print(parsed)

def main():
    parser = argparse.ArgumentParser(description="Simple Network Packet Sniffer")
    parser.add_argument("--iface", default="eth0", help="Network interface (default: eth0)")
    parser.add_argument("--count", type=int, default=0, help="Number of packets to capture (0 = infinite)")
    parser.add_argument("--pcap", help="Save captured packets to a PCAP file")
    args = parser.parse_args()

    print(f"[*] Starting sniffer on {args.iface} (count={args.count or '∞'})")
    packets = sniff(iface=args.iface, count=args.count, prn=packet_callback)

    if args.pcap:
        wrpcap(args.pcap, packets)
        print(f"[*] Saved {len(packets)} packets to {args.pcap}")

if __name__ == "__main__":
    main()
