from datetime import datetime


# ============================================================
# FEATURE EXTRACTION
# ============================================================

def extract_features(flow):

    # --------------------------------------------------------
    # TIME
    # --------------------------------------------------------

    start_time = flow.get("start_time")
    last_seen = flow.get("last_seen")

    if start_time is None or last_seen is None:
        duration = 1.0

    else:

        duration = (
            last_seen - start_time
        ).total_seconds()

        if duration <= 0:
            duration = 1.0

    # --------------------------------------------------------
    # BASIC COUNTERS
    # --------------------------------------------------------

    packet_count = flow.get(
        "packet_count",
        0
    )

    total_bytes = flow.get(
        "total_bytes",
        0
    )

    fwd_packets = flow.get(
        "fwd_packet_count",
        0
    )

    bwd_packets = flow.get(
        "bwd_packet_count",
        0
    )

    fwd_bytes = flow.get(
        "fwd_bytes",
        0
    )

    bwd_bytes = flow.get(
        "bwd_bytes",
        0
    )

    # --------------------------------------------------------
    # PROTECTION AGAINST DIVISION BY ZERO
    # --------------------------------------------------------

    safe_packet_count = max(
        packet_count,
        1
    )

    # --------------------------------------------------------
    # PACKET FEATURES
    # --------------------------------------------------------

    avg_packet_size = (
        total_bytes /
        safe_packet_count
    )

    packets_per_second = (
        packet_count /
        duration
    )

    bytes_per_second = (
        total_bytes /
        duration
    )

    # --------------------------------------------------------
    # DIRECTION RATIOS
    # --------------------------------------------------------

    fwd_bwd_packet_ratio = (
        fwd_packets /
        max(bwd_packets, 1)
    )

    fwd_bwd_byte_ratio = (
        fwd_bytes /
        max(bwd_bytes, 1)
    )

    # --------------------------------------------------------
    # TCP FLAG FEATURES
    # --------------------------------------------------------

    syn_count = flow.get(
        "syn_count",
        0
    )

    ack_count = flow.get(
        "ack_count",
        0
    )

    rst_count = flow.get(
        "rst_count",
        0
    )

    fin_count = flow.get(
        "fin_count",
        0
    )

    psh_count = flow.get(
        "psh_count",
        0
    )

    urg_count = flow.get(
        "urg_count",
        0
    )

    syn_rate = (
        syn_count /
        duration
    )

    rst_rate = (
        rst_count /
        duration
    )

    # --------------------------------------------------------
    # IAT FEATURES
    # --------------------------------------------------------

    iat_count = flow.get(
        "iat_count",
        0
    )

    iat_sum = flow.get(
        "iat_sum",
        0.0
    )

    iat_min = flow.get(
        "iat_min"
    )

    iat_max = flow.get(
        "iat_max"
    )

    if iat_count > 0:

        avg_iat = (
            iat_sum /
            iat_count
        )

    else:

        avg_iat = 0.0

    if iat_min is None:
        iat_min = 0.0

    if iat_max is None:
        iat_max = 0.0

    # --------------------------------------------------------
    # PACKET SIZE FEATURES
    # --------------------------------------------------------

    min_packet_size = flow.get(
        "min_packet_size"
    )

    max_packet_size = flow.get(
        "max_packet_size"
    )

    if min_packet_size is None:
        min_packet_size = 0

    if max_packet_size is None:
        max_packet_size = 0

    # --------------------------------------------------------
    # SOURCE SCAN FEATURES
    # --------------------------------------------------------

    scan_unique_ports = flow.get(
        "scan_unique_ports",
        0
    )

    scan_attempts = flow.get(
        "scan_attempts",
        0
    )

    scan_syn_count = flow.get(
        "scan_syn_count",
        0
    )

    # --------------------------------------------------------
    # TOKEN FEATURES
    # --------------------------------------------------------

    packet_tokens_remaining = flow.get(
        "packet_tokens_remaining",
        0
    )

    byte_tokens_remaining = flow.get(
        "byte_tokens_remaining",
        0
    )

    packet_token_exceeded = flow.get(
        "packet_token_exceeded",
        0
    )

    byte_token_exceeded = flow.get(
        "byte_token_exceeded",
        0
    )

    # --------------------------------------------------------
    # TOKEN EXHAUSTION
    # --------------------------------------------------------

    packet_bucket_capacity = (
        flow.get(
            "packet_bucket",
            {}
        ).get(
            "capacity",
            100
        )
    )

    byte_bucket_capacity = (
        flow.get(
            "byte_bucket",
            {}
        ).get(
            "capacity",
            1_000_000
        )
    )

    packet_token_usage = 1.0 - (
        packet_tokens_remaining /
        max(packet_bucket_capacity, 1)
    )

    byte_token_usage = 1.0 - (
        byte_tokens_remaining /
        max(byte_bucket_capacity, 1)
    )

    # --------------------------------------------------------
    # RETURN FEATURES
    # --------------------------------------------------------

    return {

        # ================================================
        # BASIC FLOW FEATURES
        # ================================================

        "duration": duration,

        "packet_count": packet_count,

        "total_bytes": total_bytes,

        "avg_packet_size":
            avg_packet_size,

        "packets_per_second":
            packets_per_second,

        "bytes_per_second":
            bytes_per_second,

        # ================================================
        # DIRECTION
        # ================================================

        "fwd_packet_count":
            fwd_packets,

        "bwd_packet_count":
            bwd_packets,

        "fwd_bytes":
            fwd_bytes,

        "bwd_bytes":
            bwd_bytes,

        "fwd_bwd_packet_ratio":
            fwd_bwd_packet_ratio,

        "fwd_bwd_byte_ratio":
            fwd_bwd_byte_ratio,

        # ================================================
        # TCP FLAGS
        # ================================================

        "syn_count":
            syn_count,

        "ack_count":
            ack_count,

        "rst_count":
            rst_count,

        "fin_count":
            fin_count,

        "psh_count":
            psh_count,

        "urg_count":
            urg_count,

        "syn_rate":
            syn_rate,

        "rst_rate":
            rst_rate,

        # ================================================
        # IAT
        # ================================================

        "iat_count":
            iat_count,

        "avg_iat":
            avg_iat,

        "min_iat":
            iat_min,

        "max_iat":
            iat_max,
        

        # ================================================
        # PACKET SIZE
        # ================================================

        "min_packet_size":
            min_packet_size,

        "max_packet_size":
            max_packet_size,

        # ================================================
        # PORT SCAN
        # ================================================

        "scan_unique_ports":
            scan_unique_ports,

        "scan_attempts":
            scan_attempts,

        "scan_syn_count":
            scan_syn_count,

        # ================================================
        # TOKEN FEATURES
        # ================================================

        "packet_tokens_remaining":
            packet_tokens_remaining,

        "byte_tokens_remaining":
            byte_tokens_remaining,

        "packet_token_exceeded":
            packet_token_exceeded,

        "byte_token_exceeded":
            byte_token_exceeded,

        "packet_token_usage":
            packet_token_usage,

        "byte_token_usage":
            byte_token_usage
    }