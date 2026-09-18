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
        # CICIDS-2017 TIME UNIT
        # ====================================================
        #
        # FlowManager stores time internally in seconds.
        # CICIDS-2017 duration/IAT/active/idle features use
        # microseconds.
        #
        # Convert only at the ML feature boundary.
        # ====================================================

        TIME_SCALE = 1_000_000.0

        # Keep duration in seconds for rate calculations.
        # CICIDS temporal fields are converted separately
        # at the ML feature boundary.
        duration_seconds = duration
        duration_microseconds = (
            duration_seconds * TIME_SCALE
        )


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
        # PACKET LENGTH STATISTICS
        # ====================================================

        sum_packet_size = _safe_value(
            flow.get(
                "sum_packet_size",
                total_bytes
            )
        )

        sum_packet_size_squared = _safe_value(
            flow.get(
                "sum_packet_size_squared",
                0
            )
        )

        # ----------------------------------------------------
        # Aggregate packet-length statistics
        #
        # Normal live/real flows use the calculated values.
        # Synthetic simulation profiles may optionally provide
        # independently verified CICIDS reference statistics.
        # ----------------------------------------------------

        reference_packet_length_mean = flow.get(
            "reference_packet_length_mean"
        )

        reference_packet_length_std = flow.get(
            "reference_packet_length_std"
        )

        reference_packet_length_variance = flow.get(
            "reference_packet_length_variance"
        )

        if (
            reference_packet_length_mean is not None
            and reference_packet_length_std is not None
            and reference_packet_length_variance is not None
        ):

            packet_length_mean = _safe_value(
                reference_packet_length_mean
            )

            packet_length_std = _safe_value(
                reference_packet_length_std
            )

            packet_length_variance = _safe_value(
                reference_packet_length_variance
            )

        else:

            packet_length_mean = _safe_divide(
                sum_packet_size,
                packet_count
            )

            packet_length_variance = _safe_divide(
                sum_packet_size_squared,
                packet_count
            ) - (
                packet_length_mean
                * packet_length_mean
            )

            if packet_length_variance < 0:
                packet_length_variance = 0.0

            packet_length_std = (
                packet_length_variance ** 0.5
            )


        # ====================================================
        # FORWARD PACKET LENGTH STATISTICS
        # ====================================================

        fwd_sum_packet_size = _safe_value(
            flow.get(
                "fwd_sum_packet_size",
                fwd_bytes
            )
        )

        fwd_sum_packet_size_squared = _safe_value(
            flow.get(
                "fwd_sum_packet_size_squared",
                0
            )
        )

        fwd_min_packet_size = _safe_value(
            flow.get(
                "fwd_min_packet_size",
                0
            )
        )

        fwd_max_packet_size = _safe_value(
            flow.get(
                "fwd_max_packet_size",
                0
            )
        )

        fwd_packet_length_mean = _safe_divide(
            fwd_sum_packet_size,
            fwd_packet_count
        )

        fwd_packet_length_variance = (
            _safe_divide(
                fwd_sum_packet_size_squared,
                fwd_packet_count
            )
            -
            (
                fwd_packet_length_mean
                * fwd_packet_length_mean
            )
        )

        if fwd_packet_length_variance < 0:
            fwd_packet_length_variance = 0.0

        fwd_packet_length_std = (
            fwd_packet_length_variance ** 0.5
        )


        # ====================================================
        # BACKWARD PACKET LENGTH STATISTICS
        # ====================================================

        bwd_sum_packet_size = _safe_value(
            flow.get(
                "bwd_sum_packet_size",
                bwd_bytes
            )
        )

        bwd_sum_packet_size_squared = _safe_value(
            flow.get(
                "bwd_sum_packet_size_squared",
                0
            )
        )

        bwd_min_packet_size = _safe_value(
            flow.get(
                "bwd_min_packet_size",
                0
            )
        )

        bwd_max_packet_size = _safe_value(
            flow.get(
                "bwd_max_packet_size",
                0
            )
        )

        bwd_packet_length_mean = _safe_divide(
            bwd_sum_packet_size,
            bwd_packet_count
        )

        bwd_packet_length_variance = (
            _safe_divide(
                bwd_sum_packet_size_squared,
                bwd_packet_count
            )
            -
            (
                bwd_packet_length_mean
                * bwd_packet_length_mean
            )
        )

        if bwd_packet_length_variance < 0:
            bwd_packet_length_variance = 0.0

        bwd_packet_length_std = (
            bwd_packet_length_variance ** 0.5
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

        # Convert raw flow IAT values from seconds
        # to CICIDS-2017 microseconds.
        avg_iat *= TIME_SCALE
        min_iat *= TIME_SCALE
        max_iat *= TIME_SCALE

        # The stored squared sum is in seconds².
        # Convert it to microseconds² before calculating
        # variance.
        iat_sum_squared = (
            _safe_value(
                flow.get(
                    "iat_sum_squared",
                    0
                )
            )
            * TIME_SCALE
            * TIME_SCALE
        )

        # ====================================================
        # FLOW IAT STATISTICS
        # ====================================================

        iat_variance = (
            _safe_divide(
                _safe_value(
                    iat_sum_squared
                ),
                iat_count
            )
            -
            (
                avg_iat * avg_iat
            )
        )

        if iat_variance < 0:
            iat_variance = 0.0

        iat_std = (
            iat_variance ** 0.5
        )


        # ====================================================
        # FORWARD IAT STATISTICS
        # ====================================================

        fwd_iat_count = int(
            _safe_value(
                flow.get(
                    "fwd_iat_count",
                    0
                )
            )
        )

        fwd_iat_sum = _safe_value(
            flow.get(
                "fwd_iat_sum",
                0
            )
        )

        fwd_iat_sum_squared = _safe_value(
            flow.get(
                "fwd_iat_sum_squared",
                0
            )
        )

        fwd_iat_min = _safe_value(
            flow.get(
                "fwd_iat_min",
                0
            )
        )

        fwd_iat_max = _safe_value(
            flow.get(
                "fwd_iat_max",
                0
            )
        )

        # Convert forward IAT values to microseconds.
        fwd_iat_sum *= TIME_SCALE
        fwd_iat_min *= TIME_SCALE
        fwd_iat_max *= TIME_SCALE

        fwd_iat_sum_squared *= (
            TIME_SCALE
            * TIME_SCALE
        )

        fwd_iat_total = fwd_iat_sum

        fwd_iat_mean = _safe_divide(
            fwd_iat_sum,
            fwd_iat_count
        )

        fwd_iat_variance = (
            _safe_divide(
                fwd_iat_sum_squared,
                fwd_iat_count
            )
            -
            (
                fwd_iat_mean
                * fwd_iat_mean
            )
        )

        if fwd_iat_variance < 0:
            fwd_iat_variance = 0.0

        fwd_iat_std = (
            fwd_iat_variance ** 0.5
        )


        # ====================================================
        # BACKWARD IAT STATISTICS
        # ====================================================

        bwd_iat_count = int(
            _safe_value(
                flow.get(
                    "bwd_iat_count",
                    0
                )
            )
        )

        bwd_iat_sum = _safe_value(
            flow.get(
                "bwd_iat_sum",
                0
            )
        )

        bwd_iat_sum_squared = _safe_value(
            flow.get(
                "bwd_iat_sum_squared",
                0
            )
        )

        bwd_iat_min = _safe_value(
            flow.get(
                "bwd_iat_min",
                0
            )
        )

        bwd_iat_max = _safe_value(
            flow.get(
                "bwd_iat_max",
                0
            )
        )

        # Convert backward IAT values to microseconds.
        bwd_iat_sum *= TIME_SCALE
        bwd_iat_min *= TIME_SCALE
        bwd_iat_max *= TIME_SCALE

        bwd_iat_sum_squared *= (
            TIME_SCALE
            * TIME_SCALE
        )

        bwd_iat_total = bwd_iat_sum

        bwd_iat_mean = _safe_divide(
            bwd_iat_sum,
            bwd_iat_count
        )

        bwd_iat_variance = (
            _safe_divide(
                bwd_iat_sum_squared,
                bwd_iat_count
            )
            -
            (
                bwd_iat_mean
                * bwd_iat_mean
            )
        )

        if bwd_iat_variance < 0:
            bwd_iat_variance = 0.0

        bwd_iat_std = (
            bwd_iat_variance ** 0.5
        )



        # ====================================================
        # ACTIVE / IDLE STATISTICS
        # ====================================================

        active_count = int(
            _safe_value(
                flow.get(
                    "active_count",
                    0
                )
            )
        )

        active_sum = _safe_value(
            flow.get(
                "active_sum",
                0
            )
        )

        active_sum_squared = _safe_value(
            flow.get(
                "active_sum_squared",
                0
            )
        )

        active_min = flow.get(
            "active_min"
        )

        active_max = flow.get(
            "active_max"
        )

        idle_count = int(
            _safe_value(
                flow.get(
                    "idle_count",
                    0
                )
            )
        )

        idle_sum = _safe_value(
            flow.get(
                "idle_sum",
                0
            )
        )

        idle_sum_squared = _safe_value(
            flow.get(
                "idle_sum_squared",
                0
            )
        )

        idle_min = flow.get(
            "idle_min"
        )

        idle_max = flow.get(
            "idle_max"
        )

        # ====================================================
        # CONVERT STORED ACTIVE / IDLE TIME TO MICROSECONDS
        # ====================================================

        active_sum *= TIME_SCALE
        active_sum_squared *= (
            TIME_SCALE
            * TIME_SCALE
        )

        if active_min is not None:
            active_min = (
                float(active_min)
                * TIME_SCALE
            )

        if active_max is not None:
            active_max = (
                float(active_max)
                * TIME_SCALE
            )

        idle_sum *= TIME_SCALE
        idle_sum_squared *= (
            TIME_SCALE
            * TIME_SCALE
        )

        if idle_min is not None:
            idle_min = (
                float(idle_min)
                * TIME_SCALE
            )

        if idle_max is not None:
            idle_max = (
                float(idle_max)
                * TIME_SCALE
            )

        # ----------------------------------------------------
        # Include the currently open active period.
        # Do not modify flow state while extracting features.
        # ----------------------------------------------------

        current_active_duration = 0.0

        active_start = flow.get(
            "_active_start"
        )

        current_last_activity = flow.get(
            "_last_activity_time"
        )

        if (
            active_start is not None
            and current_last_activity is not None
        ):

            try:

                current_active_duration = (
                    current_last_activity
                    -
                    active_start
                ).total_seconds()

            except (
                TypeError,
                ValueError,
                AttributeError
            ):

                current_active_duration = 0.0

        if current_active_duration < 0:
            current_active_duration = 0.0

        # Convert the currently open active period to
        # microseconds before combining with stored values.
        current_active_duration *= TIME_SCALE

        effective_active_count = active_count
        effective_active_sum = active_sum
        effective_active_sum_squared = active_sum_squared

        if current_active_duration > 0:

            effective_active_count += 1

            effective_active_sum += (
                current_active_duration
            )

            effective_active_sum_squared += (
                current_active_duration
                *
                current_active_duration
            )

            if (
                active_min is None
                or current_active_duration < active_min
            ):

                active_min = current_active_duration

            if (
                active_max is None
                or current_active_duration > active_max
            ):

                active_max = current_active_duration

        active_mean = _safe_divide(
            effective_active_sum,
            effective_active_count
        )

        active_variance = (
            _safe_divide(
                effective_active_sum_squared,
                effective_active_count
            )
            -
            (
                active_mean
                *
                active_mean
            )
        )

        if active_variance < 0:
            active_variance = 0.0

        active_std = (
            active_variance ** 0.5
        )

        active_min_value = _safe_value(
            active_min,
            0
        )

        active_max_value = _safe_value(
            active_max,
            0
        )

        idle_mean = _safe_divide(
            idle_sum,
            idle_count
        )

        idle_variance = (
            _safe_divide(
                idle_sum_squared,
                idle_count
            )
            -
            (
                idle_mean
                *
                idle_mean
            )
        )

        if idle_variance < 0:
            idle_variance = 0.0

        idle_std = (
            idle_variance ** 0.5
        )

        idle_min_value = _safe_value(
            idle_min,
            0
        )

        idle_max_value = _safe_value(
            idle_max,
            0
        )


        # ====================================================
        # TCP / HEADER FEATURES
        # ====================================================

        destination_port = int(
            _safe_value(
                flow.get(
                    "destination_port",
                    flow.get("dst_port", 0)
                )
            )
        )

        fwd_header_length = _safe_value(
            flow.get(
                "fwd_header_length",
                0
            )
        )

        bwd_header_length = _safe_value(
            flow.get(
                "bwd_header_length",
                0
            )
        )

        fwd_psh_flags = int(
            _safe_value(
                flow.get(
                    "fwd_psh_flags",
                    0
                )
            )
        )

        bwd_psh_flags = int(
            _safe_value(
                flow.get(
                    "bwd_psh_flags",
                    0
                )
            )
        )

        fwd_urg_flags = int(
            _safe_value(
                flow.get(
                    "fwd_urg_flags",
                    0
                )
            )
        )

        bwd_urg_flags = int(
            _safe_value(
                flow.get(
                    "bwd_urg_flags",
                    0
                )
            )
        )

        cwe_flag_count = int(
            _safe_value(
                flow.get(
                    "cwe_flag_count",
                    0
                )
            )
        )

        ece_flag_count = int(
            _safe_value(
                flow.get(
                    "ece_flag_count",
                    0
                )
            )
        )

        init_win_bytes_forward = _safe_value(
            flow.get(
                "init_win_bytes_forward",
                0
            )
        )

        init_win_bytes_backward = _safe_value(
            flow.get(
                "init_win_bytes_backward",
                0
            )
        )

        fwd_data_packet_count = int(
            _safe_value(
                flow.get(
                    "fwd_data_packet_count",
                    0
                )
            )
        )

        min_seg_size_forward = _safe_value(
            flow.get(
                "min_seg_size_forward",
                0
            )
        )

        fwd_packets_per_second = _safe_divide(
            fwd_packet_count,
            duration
        )

        bwd_packets_per_second = _safe_divide(
            bwd_packet_count,
            duration
        )

        reference_down_up_ratio = flow.get(
            "reference_down_up_ratio"
        )

        if reference_down_up_ratio is not None:
            down_up_ratio = _safe_value(
                reference_down_up_ratio
            )
        else:
            down_up_ratio = _safe_divide(
                bwd_packet_count,
                fwd_packet_count
            )

        avg_fwd_segment_size = _safe_divide(
            fwd_bytes,
            fwd_packet_count
        )

        avg_bwd_segment_size = _safe_divide(
            bwd_bytes,
            bwd_packet_count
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
                duration_microseconds,

            "Destination Port":
                destination_port,


            "Total Fwd Packets":
                fwd_packet_count,

            "Total Backward Packets":
                bwd_packet_count,

            "Total Length of Fwd Packets":
                fwd_bytes,

            "Total Length of Bwd Packets":
                bwd_bytes,

            # CICIDS-2017 subflow features.
            # For the live flow, the accumulated flow totals are used
            # as the current subflow approximation.
            "Subflow Fwd Packets":
                fwd_packet_count,

            "Subflow Fwd Bytes":
                fwd_bytes,

            "Subflow Bwd Packets":
                bwd_packet_count,

            "Subflow Bwd Bytes":
                bwd_bytes,


            # ----------------------------------------------
            # PACKET SIZE
            # ----------------------------------------------

            "Average Packet Size":
                avg_packet_size,

            # CICIDS-2017 bulk features
            # The training datasets contain zero values for these fields.
            "Fwd Avg Bytes/Bulk":
                0.0,

            "Fwd Avg Packets/Bulk":
                0.0,

            "Fwd Avg Bulk Rate":
                0.0,

            "Bwd Avg Bytes/Bulk":
                0.0,

            "Bwd Avg Packets/Bulk":
                0.0,

            "Bwd Avg Bulk Rate":
                0.0,

            "Min Packet Length":
                min_packet_size,

            "Max Packet Length":
                max_packet_size,

            "Avg Fwd Packet Size":
                avg_fwd_packet_size,

            "Avg Bwd Packet Size":
                avg_bwd_packet_size,
                        "Packet Length Mean":
                packet_length_mean,

            "Packet Length Std":
                packet_length_std,

            "Packet Length Variance":
                packet_length_variance,

            "Fwd Packet Length Max":
                fwd_max_packet_size,

            "Fwd Packet Length Min":
                fwd_min_packet_size,

            "Fwd Packet Length Mean":
                fwd_packet_length_mean,

            "Fwd Packet Length Std":
                fwd_packet_length_std,

            "Bwd Packet Length Max":
                bwd_max_packet_size,

            "Bwd Packet Length Min":
                bwd_min_packet_size,

            "Bwd Packet Length Mean":
                bwd_packet_length_mean,

            "Bwd Packet Length Std":
                bwd_packet_length_std,


            # ----------------------------------------------
            # RATES
            # ----------------------------------------------

            "Flow Packets/s":
                packets_per_second,

            "Flow Bytes/s":
                bytes_per_second,

            "Fwd Packets/s":
                fwd_packets_per_second,

            "Bwd Packets/s":
                bwd_packets_per_second,

            "Down/Up Ratio":
                down_up_ratio,

            "Fwd Header Length":
                fwd_header_length,

            "Fwd Header Length.1":
                fwd_header_length,

            "Bwd Header Length":
                bwd_header_length,

            "Init_Win_bytes_forward":
                init_win_bytes_forward,

            "Init_Win_bytes_backward":
                init_win_bytes_backward,

            "act_data_pkt_fwd":
                fwd_data_packet_count,

            "min_seg_size_forward":
                min_seg_size_forward,

            "Avg Fwd Segment Size":
                avg_fwd_segment_size,

            "Avg Bwd Segment Size":
                avg_bwd_segment_size,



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

            "Fwd PSH Flags":
                fwd_psh_flags,

            "Bwd PSH Flags":
                bwd_psh_flags,

            "Fwd URG Flags":
                fwd_urg_flags,

            "Bwd URG Flags":
                bwd_urg_flags,

            "CWE Flag Count":
                cwe_flag_count,

            "ECE Flag Count":
                ece_flag_count,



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

            "Flow IAT Mean":
                avg_iat,

            "Flow IAT Std":
                iat_std,

            "Flow IAT Max":
                max_iat,

            "Flow IAT Min":
                min_iat,

            "Fwd IAT Total":
                fwd_iat_total,

            "Fwd IAT Mean":
                fwd_iat_mean,

            "Fwd IAT Std":
                fwd_iat_std,

            "Fwd IAT Max":
                fwd_iat_max,

            "Fwd IAT Min":
                fwd_iat_min,

            "Bwd IAT Total":
                bwd_iat_total,

            "Bwd IAT Mean":
                bwd_iat_mean,

            "Bwd IAT Std":
                bwd_iat_std,

            "Bwd IAT Max":
                bwd_iat_max,

            "Bwd IAT Min":
                bwd_iat_min,
                        # ----------------------------------------------
            # ACTIVE / IDLE
            # ----------------------------------------------

            "Active Mean":
                active_mean,

            "Active Std":
                active_std,

            "Active Max":
                active_max_value,

            "Active Min":
                active_min_value,

            "Idle Mean":
                idle_mean,

            "Idle Std":
                idle_std,

            "Idle Max":
                idle_max_value,

            "Idle Min":
                idle_min_value,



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