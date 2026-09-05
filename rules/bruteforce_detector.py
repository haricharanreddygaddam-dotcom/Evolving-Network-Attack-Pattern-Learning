# ============================================================
# BRUTE FORCE DETECTOR
# Evidence-based authentication attack detection
# ============================================================

def _number(features, key, default=0):

    try:

        value = features.get(
            key,
            default
        )

        if value is None:
            return default

        return float(value)

    except (
        TypeError,
        ValueError
    ):

        return default


def detect_bruteforce(features):

    if not isinstance(
        features,
        dict
    ):

        return False


    packet_count = _number(
        features,
        "packet_count"
    )

    duration = _number(
        features,
        "duration",
        0
    )

    packets_per_second = _number(
        features,
        "packets_per_second"
    )

    scan_attempts = _number(
        features,
        "scan_attempts"
    )

    unique_ports = _number(
        features,
        "scan_unique_ports"
    )

    syn_count = _number(
        features,
        "SYN Flag Count"
    )

    ack_count = _number(
        features,
        "ACK Flag Count"
    )

    fwd_packets = _number(
        features,
        "Total Fwd Packets"
    )

    bwd_packets = _number(
        features,
        "Total Backward Packets"
    )


    # --------------------------------------------------------
    # Need enough traffic
    # --------------------------------------------------------

    if packet_count < 25:
        return False


    # --------------------------------------------------------
    # Do not classify high-rate flooding as brute force
    # --------------------------------------------------------

    if packets_per_second >= 50:
        return False


    # --------------------------------------------------------
    # Brute force normally targets one service/port.
    # Broad port diversity is more likely scanning.
    # --------------------------------------------------------

    if unique_ports >= 5:
        return False


    # --------------------------------------------------------
    # Repeated attempts are essential.
    # --------------------------------------------------------

    repeated_attempts = (
        scan_attempts >= 10
    )


    # --------------------------------------------------------
    # Bidirectional communication
    # --------------------------------------------------------

    response_pattern = (
        fwd_packets >= 5
        and bwd_packets >= 3
        and ack_count >= 3
    )


    # --------------------------------------------------------
    # Short repeated session
    # --------------------------------------------------------

    short_session = (
        0 < duration <= 120
    )


    # --------------------------------------------------------
    # Strong authentication-like pattern
    # --------------------------------------------------------

    if (
        repeated_attempts
        and response_pattern
        and short_session
    ):

        return True


    # --------------------------------------------------------
    # SYN + repeated attempts
    # --------------------------------------------------------

    if (
        repeated_attempts
        and syn_count >= 3
        and short_session
    ):

        return True


    return False