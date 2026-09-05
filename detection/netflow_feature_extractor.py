# ============================================================
# NETFLOW FEATURE EXTRACTOR
# TOKEN-BASED / BOUNDED FLOW COMPATIBLE
# ============================================================


# ============================================================
# SAFE HELPERS
# ============================================================

def _safe_divide(a, b):

    try:

        if b is None or b == 0:
            return 0.0

        return float(a) / float(b)

    except (
        TypeError,
        ValueError
    ):

        return 0.0


def _safe_value(value, default=0):

    if value is None:
        return default

    try:

        return float(value)

    except (
        TypeError,
        ValueError
    ):

        return default


# ============================================================
# NETFLOW FEATURE EXTRACTOR CLASS
# ============================================================

class NetFlowFeatureExtractor:

    """
    Token-based NetFlow feature extractor.

    Compatible with:

        netflow_extractor = NetFlowFeatureExtractor()

        features = netflow_extractor.extract(flow)

    No continuously growing packet arrays are required.
    """

    # ========================================================
    # EXTRACT
    # ========================================================

    def extract(self, flow):

        if not isinstance(flow, dict):

            return {}

        # ====================================================
        # TIME
        # ====================================================

        start_time = flow.get(
            "start_time"
        )

        last_seen = flow.get(
            "last_seen"
        )

        if (
            start_time is None
            or last_seen is None
        ):

            duration = 1.0

        else:

            try:

                duration = (
                    last_seen
                    -
                    start_time
                ).total_seconds()

            except (
                TypeError,
                ValueError,
                AttributeError
            ):

                duration = 1.0

        if duration <= 0:

            duration = 1.0


        # ====================================================
        # BASIC FLOW COUNTERS
        # ====================================================

        packet_count = int(
            _safe_value(
                flow.get(
                    "packet_count",
                    0
                )
            )
        )

        total_bytes = _safe_value(
            flow.get(
                "total_bytes",
                0
            )
        )

        fwd_packet_count = int(
            _safe_value(
                flow.get(
                    "fwd_packet_count",
                    0
                )
            )
        )

        bwd_packet_count = int(
            _safe_value(
                flow.get(
                    "bwd_packet_count",
                    0
                )
            )
        )

        fwd_bytes = _safe_value(
            flow.get(
                "fwd_bytes",
                0
            )
        )

        bwd_bytes = _safe_value(
            flow.get(
                "bwd_bytes",
                0
            )
        )


        # ====================================================
        # FLOW RATE
        # ====================================================

        packets_per_second = _safe_divide(
            packet_count,
            duration
        )

        bytes_per_second = _safe_divide(
            total_bytes,
            duration
        )


        # ====================================================
        # PACKET SIZE
        # ====================================================

        avg_packet_size = _safe_divide(
            total_bytes,
            packet_count
        )

        min_packet_size = _safe_value(
            flow.get(
                "min_packet_size",
                0
            )
        )

        max_packet_size = _safe_value(
            flow.get(
                "max_packet_size",
                0
            )
        )


        # ====================================================
        # FORWARD / BACKWARD
        # ====================================================

        avg_fwd_packet_size = _safe_divide(
            fwd_bytes,
            fwd_packet_count
        )

        avg_bwd_packet_size = _safe_divide(
            bwd_bytes,
            bwd_packet_count
        )

        fwd_bwd_packet_ratio = _safe_divide(
            fwd_packet_count,
            max(
                bwd_packet_count,
                1
            )
        )

        fwd_bwd_byte_ratio = _safe_divide(
            fwd_bytes,
            max(
                bwd_bytes,
                1
            )
        )


        # ====================================================
        # TCP FLAGS
        # ====================================================

        syn_count = int(
            _safe_value(
                flow.get(
                    "syn_count",
                    0
                )
            )
        )

        ack_count = int(
            _safe_value(
                flow.get(
                    "ack_count",
                    0
                )
            )
        )

        rst_count = int(
            _safe_value(
                flow.get(
                    "rst_count",
                    0
                )
            )
        )

        fin_count = int(
            _safe_value(
                flow.get(
                    "fin_count",
                    0
                )
            )
        )

        psh_count = int(
            _safe_value(
                flow.get(
                    "psh_count",
                    0
                )
            )
        )

        urg_count = int(
            _safe_value(
                flow.get(
                    "urg_count",
                    0
                )
            )
        )


        # ====================================================
        # TCP FLAG RATES
        # ====================================================

        syn_rate = _safe_divide(
            syn_count,
            duration
        )

        ack_rate = _safe_divide(
            ack_count,
            duration
        )

        rst_rate = _safe_divide(
            rst_count,
            duration
        )

        fin_rate = _safe_divide(
            fin_count,
            duration
        )


        # ====================================================
        # IAT
        # ====================================================

        iat_count = int(
            _safe_value(
                flow.get(
                    "iat_count",
                    0
                )
            )
        )

        iat_sum = _safe_value(
            flow.get(
                "iat_sum",
                0
            )
        )

        avg_iat = _safe_divide(
            iat_sum,
            iat_count
        )

        min_iat = _safe_value(
            flow.get(
                "iat_min",
                0
            )
        )

        max_iat = _safe_value(
            flow.get(
                "iat_max",
                0
            )
        )


        # ====================================================
        # SCAN FEATURES
        # ====================================================

                # ====================================================
        # SOURCE-WIDE SCAN FEATURES
        #
        # These represent accumulated scan behavior from the
        # source IP, rather than only the current flow.
        # ====================================================

        scan_unique_ports = int(
            _safe_value(
                flow.get(
                    "source_scan_unique_ports",
                    0
                )
            )
        )

        scan_attempts = int(
            _safe_value(
                flow.get(
                    "source_scan_attempts",
                    0
                )
            )
        )

        scan_syn_count = int(
            _safe_value(
                flow.get(
                    "source_scan_syn_count",
                    0
                )
            )
        )


        # ====================================================
        # SCAN RATES
        # ====================================================

        scan_port_rate = _safe_divide(
            scan_unique_ports,
            duration
        )

        scan_attempt_rate = _safe_divide(
            scan_attempts,
            duration
        )

        scan_syn_rate = _safe_divide(
            scan_syn_count,
            duration
        )


        # ====================================================
        # TOKEN FEATURES
        # ====================================================

        packet_tokens_remaining = _safe_value(
            flow.get(
                "packet_tokens_remaining",
                0
            )
        )

        byte_tokens_remaining = _safe_value(
            flow.get(
                "byte_tokens_remaining",
                0
            )
        )

        packet_token_exceeded = int(
            _safe_value(
                flow.get(
                    "packet_token_exceeded",
                    0
                )
            )
        )

        byte_token_exceeded = int(
            _safe_value(
                flow.get(
                    "byte_token_exceeded",
                    0
                )
            )
        )

        packet_token_usage = _safe_value(
            flow.get(
                "packet_token_usage",
                0
            )
        )

        byte_token_usage = _safe_value(
            flow.get(
                "byte_token_usage",
                0
            )
        )


        # ====================================================
        # TOKEN EXHAUSTION
        # ====================================================

        packet_bucket_exhausted = (
            1
            if packet_token_exceeded > 0
            else 0
        )

        byte_bucket_exhausted = (
            1
            if byte_token_exceeded > 0
            else 0
        )


        # ====================================================
        # TCP BEHAVIOR RATIOS
        # ====================================================

        syn_ack_ratio = _safe_divide(
            syn_count,
            max(
                ack_count,
                1
            )
        )

        rst_syn_ratio = _safe_divide(
            rst_count,
            max(
                syn_count,
                1
            )
        )

        fin_syn_ratio = _safe_divide(
            fin_count,
            max(
                syn_count,
                1
            )
        )


        # ====================================================
        # RETURN FEATURES
        # ====================================================

        return {

            # ----------------------------------------------
            # FLOW
            # ----------------------------------------------

            "Flow Duration":
                duration,

            "Total Fwd Packets":
                fwd_packet_count,

            "Total Backward Packets":
                bwd_packet_count,

            "Total Length of Fwd Packets":
                fwd_bytes,

            "Total Length of Bwd Packets":
                bwd_bytes,


            # ----------------------------------------------
            # PACKET SIZE
            # ----------------------------------------------

            "Average Packet Size":
                avg_packet_size,

            "Min Packet Length":
                min_packet_size,

            "Max Packet Length":
                max_packet_size,

            "Avg Fwd Packet Size":
                avg_fwd_packet_size,

            "Avg Bwd Packet Size":
                avg_bwd_packet_size,


            # ----------------------------------------------
            # RATES
            # ----------------------------------------------

            "Flow Packets/s":
                packets_per_second,

            "Flow Bytes/s":
                bytes_per_second,


            # ----------------------------------------------
            # TCP FLAGS
            # ----------------------------------------------

            "SYN Flag Count":
                syn_count,

            "ACK Flag Count":
                ack_count,

            "RST Flag Count":
                rst_count,

            "FIN Flag Count":
                fin_count,

            "PSH Flag Count":
                psh_count,

            "URG Flag Count":
                urg_count,


            # ----------------------------------------------
            # FLAG RATES
            # ----------------------------------------------

            "SYN Rate":
                syn_rate,

            "ACK Rate":
                ack_rate,

            "RST Rate":
                rst_rate,

            "FIN Rate":
                fin_rate,


            # ----------------------------------------------
            # IAT
            # ----------------------------------------------

            "IAT Count":
                iat_count,

            "Average IAT":
                avg_iat,

            "Min IAT":
                min_iat,

            "Max IAT":
                max_iat,


            # ----------------------------------------------
            # DIRECTION
            # ----------------------------------------------

            "Fwd/Bwd Packet Ratio":
                fwd_bwd_packet_ratio,

            "Fwd/Bwd Byte Ratio":
                fwd_bwd_byte_ratio,


            # ----------------------------------------------
            # SCAN
            # ----------------------------------------------

            "Unique Destination Ports":
                scan_unique_ports,

            "Scan Attempts":
                scan_attempts,

            "Scan SYN Count":
                scan_syn_count,

            "Scan Port Rate":
                scan_port_rate,

            "Scan Attempt Rate":
                scan_attempt_rate,

            "Scan SYN Rate":
                scan_syn_rate,


            # ----------------------------------------------
            # TCP BEHAVIOR
            # ----------------------------------------------

            "SYN/ACK Ratio":
                syn_ack_ratio,

            "RST/SYN Ratio":
                rst_syn_ratio,

            "FIN/SYN Ratio":
                fin_syn_ratio,


            # ----------------------------------------------
            # TOKEN SYSTEM
            # ----------------------------------------------

            "Packet Tokens Remaining":
                packet_tokens_remaining,

            "Byte Tokens Remaining":
                byte_tokens_remaining,

            "Packet Token Usage":
                packet_token_usage,

            "Byte Token Usage":
                byte_token_usage,

            "Packet Token Exceeded":
                packet_token_exceeded,

            "Byte Token Exceeded":
                byte_token_exceeded,

            "Packet Bucket Exhausted":
                packet_bucket_exhausted,

            "Byte Bucket Exhausted":
                byte_bucket_exhausted,


            # ----------------------------------------------
            # COMPATIBILITY FEATURES
            # ----------------------------------------------

            "duration":
                duration,

            "packet_count":
                packet_count,

            "total_bytes":
                total_bytes,

            "avg_packet_size":
                avg_packet_size,

            "packets_per_second":
                packets_per_second,

            "bytes_per_second":
                bytes_per_second,

            "scan_unique_ports":
                scan_unique_ports,

            "scan_attempts":
                scan_attempts,

            "scan_syn_count":
                scan_syn_count
        }


# ============================================================
# FUNCTION COMPATIBILITY
# ============================================================

def extract_netflow_features(flow):

    extractor = NetFlowFeatureExtractor()

    return extractor.extract(
        flow
    )


def extract_features(flow):

    extractor = NetFlowFeatureExtractor()

    return extractor.extract(
        flow
    )