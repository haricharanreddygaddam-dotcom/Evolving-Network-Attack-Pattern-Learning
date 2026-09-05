# ============================================================
# PORT SCAN DETECTOR
# ============================================================
#
# Detects source-level reconnaissance rather than requiring
# one flow to contain a large number of packets.
#
# This is designed for controlled lab testing such as Nmap
# against a system you own.
# ============================================================


SCAN_WINDOW_SECONDS = 15

MIN_UNIQUE_PORTS = 8
MIN_SCAN_ATTEMPTS = 8
MIN_SYN_ATTEMPTS = 5


def detect_port_scan(features):

    if not isinstance(features, dict):
        return False

    unique_ports = int(
        features.get(
            "scan_unique_ports",
            0
        )
    )

    attempts = int(
        features.get(
            "scan_attempts",
            0
        )
    )

    syn_count = int(
        features.get(
            "scan_syn_count",
            0
        )
    )

    # --------------------------------------------------------
    # Primary detection
    # --------------------------------------------------------
    #
    # Multiple ports contacted by the same source within the
    # source tracking window.
    #
    # --------------------------------------------------------

    if (
        unique_ports >= MIN_UNIQUE_PORTS
        and attempts >= MIN_SCAN_ATTEMPTS
        and syn_count >= MIN_SYN_ATTEMPTS
    ):

        return True

    return False