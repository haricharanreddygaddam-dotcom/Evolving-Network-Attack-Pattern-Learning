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

    data["src_ip"] = packet[IP].src
    data["dst_ip"] = packet[IP].dst

    data["protocol"] = packet[IP].proto

    data["flags"] = []

    # --------------------------------------------------------
    # IP HEADER
    # --------------------------------------------------------

    try:
        data["ip_header_length"] = int(
            packet[IP].ihl or 5
        ) * 4
    except Exception:
        data["ip_header_length"] = 20

    # --------------------------------------------------------
    # TCP
    # --------------------------------------------------------

    if TCP in packet:

        tcp = packet[TCP]

        data["transport"] = "TCP"

        data["src_port"] = tcp.sport
        data["dst_port"] = tcp.dport

        data["flags"] = list(
            str(tcp.flags)
        )

        # ----------------------------------------------------
        # TCP HEADER LENGTH
        # ----------------------------------------------------

        try:

            data["tcp_header_length"] = int(
                tcp.dataofs or 5
            ) * 4

        except Exception:

            data["tcp_header_length"] = 20

        # ----------------------------------------------------
        # TCP WINDOW
        # ----------------------------------------------------

        try:

            data["tcp_window"] = int(
                tcp.window
            )

        except Exception:

            data["tcp_window"] = 0

        # ----------------------------------------------------
        # TCP SEGMENT SIZE
        # ----------------------------------------------------

        try:

            data["tcp_segment_size"] = max(
                len(packet[TCP].payload),
                0
            )

        except Exception:

            data["tcp_segment_size"] = 0

        # ----------------------------------------------------
        # TCP HEADER + IP HEADER
        #
        # CICIDS "Header Length" is represented in bytes.
        # ----------------------------------------------------

        data["transport_header_length"] = (
            data["ip_header_length"]
            +
            data["tcp_header_length"]
        )

    # --------------------------------------------------------
    # UDP
    # --------------------------------------------------------

    elif UDP in packet:

        udp = packet[UDP]

        data["transport"] = "UDP"

        data["src_port"] = udp.sport
        data["dst_port"] = udp.dport

        # UDP header is 8 bytes

        data["tcp_header_length"] = 0

        data["tcp_window"] = 0

        try:

            data["tcp_segment_size"] = max(
                len(udp.payload),
                0
            )

        except Exception:

            data["tcp_segment_size"] = 0

        data["transport_header_length"] = (
            data["ip_header_length"]
            + 8
        )

    # --------------------------------------------------------
    # OTHER
    # --------------------------------------------------------

    else:

        data["transport"] = "Other"

        data["src_port"] = 0
        data["dst_port"] = 0

        data["tcp_header_length"] = 0
        data["tcp_window"] = 0
        data["tcp_segment_size"] = 0

        data["transport_header_length"] = (
            data["ip_header_length"]
        )

    # --------------------------------------------------------
    # PACKET SIZE
    # --------------------------------------------------------

    data["packet_size"] = len(packet)

    # --------------------------------------------------------
    # APPLICATION PAYLOAD
    # --------------------------------------------------------

    payload = _decode_payload(packet)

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