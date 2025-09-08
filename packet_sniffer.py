# file: packet_sniffer.py
from scapy.all import sniff

def packet_callback(packet):
    print(packet.summary())

# Capture packets on interface eth0
sniff(iface="eth0", prn=packet_callback, store=False)
