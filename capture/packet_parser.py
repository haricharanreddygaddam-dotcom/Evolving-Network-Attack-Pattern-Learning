from scapy.layers.inet import IP, TCP, UDP
from datetime import datetime


def parse_packet(packet):

    if IP not in packet:
        return None

    data = {}

    data["timestamp"] = datetime.now().strftime("%H:%M:%S")

    data["src_ip"] = packet[IP].src
    data["dst_ip"] = packet[IP].dst

    data["protocol"] = packet[IP].proto

    data["flags"] = []

    if TCP in packet:

        data["transport"] = "TCP"

        data["src_port"] = packet[TCP].sport
        data["dst_port"] = packet[TCP].dport

        data["flags"] = list(str(packet[TCP].flags))

    elif UDP in packet:

        data["transport"] = "UDP"

        data["src_port"] = packet[UDP].sport
        data["dst_port"] = packet[UDP].dport

    else:

        data["transport"] = "Other"

        data["src_port"] = 0
        data["dst_port"] = 0

    data["packet_size"] = len(packet)

    return data