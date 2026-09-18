# ============================================================
# PACKET PARSER
# ============================================================

from scapy.layers.inet import IP, TCP, UDP
from scapy.packet import Raw

from datetime import datetime


# ============================================================
# PAYLOAD DECODER
# ============================================================

def _decode_payload(packet):

    if Raw not in packet:
        return ""

    try:

        raw_data = bytes(
            packet[Raw].load
        )

        return raw_data.decode(
            "utf-8",
            errors="ignore"
        )

    except Exception:

        return ""


# ============================================================
# PACKET PARSER
# ============================================================

def parse_packet(packet):

    if IP not in packet:
        return None

    data = {}

    # --------------------------------------------------------
    # BASIC INFORMATION
    # --------------------------------------------------------

    data["timestamp"] = (
        datetime.now().strftime("%H:%M:%S")
    )

    data["src_ip"] = (
        packet[IP].src
    )

    data["dst_ip"] = (
        packet[IP].dst
    )

    data["protocol"] = (
        packet[IP].proto
    )

    data["flags"] = []


    # --------------------------------------------------------
    # TCP
    # --------------------------------------------------------

    if TCP in packet:

        data["transport"] = "TCP"

        data["src_port"] = (
            packet[TCP].sport
        )

        data["dst_port"] = (
            packet[TCP].dport
        )

        data["flags"] = list(
            str(packet[TCP].flags)
        )


    # --------------------------------------------------------
    # UDP
    # --------------------------------------------------------

    elif UDP in packet:

        data["transport"] = "UDP"

        data["src_port"] = (
            packet[UDP].sport
        )

        data["dst_port"] = (
            packet[UDP].dport
        )


    # --------------------------------------------------------
    # OTHER
    # --------------------------------------------------------

    else:

        data["transport"] = "Other"

        data["src_port"] = 0

        data["dst_port"] = 0


    # --------------------------------------------------------
    # PACKET SIZE
    # --------------------------------------------------------

    data["packet_size"] = len(
        packet
    )


    # --------------------------------------------------------
    # APPLICATION PAYLOAD
    # --------------------------------------------------------

    payload = _decode_payload(
        packet
    )

    data["payload"] = payload


    # --------------------------------------------------------
    # PAYLOAD SIZE
    # --------------------------------------------------------

    data["payload_size"] = len(
        payload.encode(
            "utf-8",
            errors="ignore"
        )
    )


    return data