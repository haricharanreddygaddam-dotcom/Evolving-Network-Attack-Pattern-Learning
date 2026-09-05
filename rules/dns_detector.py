# ============================================================
# DNS TUNNEL DETECTOR
# ============================================================

def detect_dns_tunnel(info):

    if not isinstance(info, dict):
        return False

    try:

        dst_port = int(
            info.get(
                "dst_port",
                0
            )
        )

    except (
        TypeError,
        ValueError
    ):

        dst_port = 0

    try:

        packet_size = int(
            info.get(
                "packet_size",
                0
            )
        )

    except (
        TypeError,
        ValueError
    ):

        packet_size = 0

    # DNS traffic only
    if dst_port != 53:
        return False

    # Large DNS packet
    if packet_size > 200:
        return True

    return False