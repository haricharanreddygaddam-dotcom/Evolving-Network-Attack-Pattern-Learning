from collections import defaultdict
from datetime import datetime
import threading


# ============================================================
# CONFIGURATION
# ============================================================

# How long an inactive flow remains in memory
FLOW_TIMEOUT_SECONDS = 60

# Packet token bucket
PACKET_BUCKET_CAPACITY = 100
PACKET_REFILL_RATE = 50.0

# Byte token bucket
BYTE_BUCKET_CAPACITY = 1_000_000
BYTE_REFILL_RATE = 500_000.0

# Source scan token bucket
SCAN_BUCKET_CAPACITY = 20
SCAN_REFILL_RATE = 2.0

# Number of ports remembered for source scan behavior
MAX_TRACKED_PORTS = 100

# Protect shared flow state
_flow_lock = threading.RLock()


# ============================================================
# TOKEN BUCKET
# ============================================================

def _create_token_bucket(
    capacity,
    refill_rate
):
    return {
        "tokens": float(capacity),
        "capacity": float(capacity),
        "refill_rate": float(refill_rate),
        "last_refill": datetime.now()
    }


def _refill_bucket(bucket):
    now = datetime.now()

    elapsed = (
        now - bucket["last_refill"]
    ).total_seconds()

    if elapsed <= 0:
        return

    bucket["tokens"] = min(
        bucket["capacity"],
        bucket["tokens"]
        + elapsed * bucket["refill_rate"]
    )

    bucket["last_refill"] = now


def _consume_token(
    bucket,
    amount=1
):
    _refill_bucket(bucket)

    if bucket["tokens"] >= amount:

        bucket["tokens"] -= amount

        return True

    return False


# ============================================================
# SAFE FLOAT HELPER
# ============================================================

def _safe_float(
    value,
    default=0.0
):

    try:

        if value is None:
            return default

        return float(value)

    except (
        TypeError,
        ValueError
    ):

        return default


# ============================================================
# FLOW STORAGE
# ============================================================

def _new_flow():

    return {

        # ----------------------------------------------------
        # FLOW IDENTITY
        # ----------------------------------------------------

        "src_ip": None,
        "dst_ip": None,
        "src_port": None,
        "dst_port": None,
        "transport": None,
                # ----------------------------------------------------
        # PACKET / TCP METADATA
        # ----------------------------------------------------

        "destination_port": 0,

        "fwd_header_length": 0,
        "bwd_header_length": 0,

        "init_win_bytes_forward": 0,
        "init_win_bytes_backward": 0,

        "min_seg_size_forward": 0,

        "fwd_data_packet_count": 0,

        # TCP flag subsets
        "fwd_psh_flags": 0,
        "bwd_psh_flags": 0,

        "fwd_urg_flags": 0,
        "bwd_urg_flags": 0,

        "cwe_flag_count": 0,
        "ece_flag_count": 0,

        # ----------------------------------------------------
        # TIME
        # ----------------------------------------------------

        "start_time": None,
        "last_seen": None,

        # ----------------------------------------------------
        # GENERAL COUNTERS
        # ----------------------------------------------------

        "packet_count": 0,
        "total_bytes": 0,

        "fwd_packet_count": 0,
        "bwd_packet_count": 0,

        "fwd_bytes": 0,
        "bwd_bytes": 0,

        # ----------------------------------------------------
        # RUNNING PACKET STATISTICS
        # ----------------------------------------------------

        "min_packet_size": None,
        "max_packet_size": None,
        "sum_packet_size": 0,
        "sum_packet_size_squared": 0,

        "fwd_min_packet_size": None,
        "fwd_max_packet_size": None,
        "fwd_sum_packet_size": 0,
        "fwd_sum_packet_size_squared": 0,

        "bwd_min_packet_size": None,
        "bwd_max_packet_size": None,
        "bwd_sum_packet_size": 0,
        "bwd_sum_packet_size_squared": 0,

        # ----------------------------------------------------
        # RUNNING IAT STATISTICS
        # ----------------------------------------------------

        "iat_count": 0,
        "iat_sum": 0.0,
        "iat_sum_squared": 0.0,
        "iat_min": None,
        "iat_max": None,

        "fwd_iat_count": 0,
        "fwd_iat_sum": 0.0,
        "fwd_iat_sum_squared": 0.0,
        "fwd_iat_min": None,
        "fwd_iat_max": None,

        "bwd_iat_count": 0,
        "bwd_iat_sum": 0.0,
        "bwd_iat_sum_squared": 0.0,
        "bwd_iat_min": None,
        "bwd_iat_max": None,

        # ----------------------------------------------------
        # TCP FLAGS
        # ----------------------------------------------------

        "syn_count": 0,
        "ack_count": 0,
        "rst_count": 0,
        "fin_count": 0,
        "psh_count": 0,
        "urg_count": 0,

        # ----------------------------------------------------
        # TOKEN BUCKETS
        # ----------------------------------------------------

        "packet_bucket": _create_token_bucket(
            PACKET_BUCKET_CAPACITY,
            PACKET_REFILL_RATE
        ),

        "byte_bucket": _create_token_bucket(
            BYTE_BUCKET_CAPACITY,
            BYTE_REFILL_RATE
        ),

        # ----------------------------------------------------
        # TOKEN EVENTS
        # ----------------------------------------------------

        "packet_token_exceeded": 0,
        "byte_token_exceeded": 0,

        # ----------------------------------------------------
        # SOURCE SCAN METRICS
        # ----------------------------------------------------

        "scan_unique_ports": 0,
        "scan_attempts": 0,
        "scan_syn_count": 0,

        # ----------------------------------------------------
        # INTERNAL
        # ----------------------------------------------------

        "_last_packet_time": None,
        "_last_direction": None,

        # ----------------------------------------------------
        # ACTIVE / IDLE FLOW STATE
        # ----------------------------------------------------

        "_active_start": None,
        "_last_activity_time": None,

        "active_count": 0,
        "active_sum": 0.0,
        "active_sum_squared": 0.0,
        "active_min": None,
        "active_max": None,

        "idle_count": 0,
        "idle_sum": 0.0,
        "idle_sum_squared": 0.0,
        "idle_min": None,
        "idle_max": None,

        "_idle_threshold": 1.0
    }


flows = defaultdict(_new_flow)


# ============================================================
# SOURCE TOKEN STATE
# ============================================================

source_activity = {}


def _new_source_activity():

    return {

        "first_seen": datetime.now(),
        "last_seen": datetime.now(),

        "attempts": 0,
        "syn_count": 0,

        "ports": set(),

        "scan_bucket": _create_token_bucket(
            SCAN_BUCKET_CAPACITY,
            SCAN_REFILL_RATE
        )
    }


def _get_source_activity(src_ip):

    activity = source_activity.get(src_ip)

    if activity is None:

        activity = _new_source_activity()

        source_activity[src_ip] = activity

    return activity


# ============================================================
# SOURCE BEHAVIOR
# ============================================================

# ============================================================
# SOURCE BEHAVIOR
# ============================================================

def _update_source_behavior(packet_info):

    if not isinstance(packet_info, dict):

        return {
            "unique_ports": 0,
            "attempts": 0,
            "syn_count": 0,
            "scan_token_allowed": True
        }


    src_ip = packet_info.get(
        "src_ip"
    )

    dst_port = packet_info.get(
        "dst_port"
    )

    transport = str(
        packet_info.get(
            "transport",
            ""
        )
        or ""
    ).upper()


    flags = packet_info.get(
        "flags",
        []
    )

    if not isinstance(
        flags,
        (list, tuple, set)
    ):

        flags = []


    flags = set(
        str(flag).upper()
        for flag in flags
    )


    if not src_ip:

        return {
            "unique_ports": 0,
            "attempts": 0,
            "syn_count": 0,
            "scan_token_allowed": True
        }


    activity = _get_source_activity(
        src_ip
    )


    now = datetime.now()

    activity["last_seen"] = now


    # ========================================================
    # ONLY TCP CAN PROVIDE SYN-BASED PORT-SCAN EVIDENCE
    # ========================================================

    is_tcp = (
        transport == "TCP"
    )


    is_syn = (
        is_tcp
        and "S" in flags
        and "A" not in flags
    )


    is_rst = (
        is_tcp
        and "R" in flags
    )


    # ========================================================
    # DESTINATION PORT TRACKING
    #
    # Keep tracking unique ports for TCP scanning.
    # UDP multicast/broadcast traffic must not become scan
    # attempts merely because many packets are observed.
    # ========================================================

    new_port = False

    if (
        is_tcp
        and dst_port is not None
    ):

        try:

            dst_port_int = int(
                dst_port
            )

        except (
            TypeError,
            ValueError
        ):

            dst_port_int = None


        if dst_port_int is not None:

            if dst_port_int not in activity["ports"]:

                new_port = True

                activity["ports"].add(
                    dst_port_int
                )


                # Prevent unbounded memory growth
                if (
                    len(activity["ports"])
                    > MAX_TRACKED_PORTS
                ):

                    activity["ports"] = set(
                        list(
                            activity["ports"]
                        )[
                            -MAX_TRACKED_PORTS:
                        ]
                    )


    # ========================================================
    # SCAN ATTEMPT
    #
    # IMPORTANT:
    #
    # We no longer increment attempts for every packet.
    #
    # A scan attempt is counted primarily from a TCP SYN.
    # ========================================================

    scan_attempt = False


    if is_syn:

        scan_attempt = True


    # A TCP reset can also provide useful evidence that a
    # connection probe received a response. Do not count every
    # RST as a scan, only when it is associated with a tracked
    # destination port.
    elif (
        is_rst
        and new_port
    ):

        scan_attempt = True


    if scan_attempt:

        scan_token_allowed = _consume_token(
            activity["scan_bucket"],
            1
        )


        if scan_token_allowed:

            activity["attempts"] += 1


        if is_syn:

            activity["syn_count"] += 1


    else:

        scan_token_allowed = True


    # ========================================================
    # RETURN SOURCE-LEVEL METRICS
    # ========================================================

    return {

        "unique_ports": len(
            activity["ports"]
        ),

        "attempts": activity[
            "attempts"
        ],

        "syn_count": activity[
            "syn_count"
        ],

        "scan_token_allowed":
            scan_token_allowed
    }

# ============================================================
# FLOW EXPIRATION
# ============================================================

def cleanup_expired_flows():

    now = datetime.now()

    expired_keys = []

    with _flow_lock:

        for key, flow in list(
            flows.items()
        ):

            last_seen = flow.get(
                "last_seen"
            )

            if last_seen is None:
                continue

            age = (
                now - last_seen
            ).total_seconds()

            if age > FLOW_TIMEOUT_SECONDS:

                expired_keys.append(
                    key
                )

        for key in expired_keys:

            del flows[key]

    # --------------------------------------------------------
    # Cleanup source activity
    # --------------------------------------------------------

    expired_sources = []

    for src_ip, activity in list(
        source_activity.items()
    ):

        age = (
            now - activity["last_seen"]
        ).total_seconds()

        if age > FLOW_TIMEOUT_SECONDS:

            expired_sources.append(
                src_ip
            )

    for src_ip in expired_sources:

        del source_activity[src_ip]


# ============================================================
# RUNNING STATISTICS
# ============================================================

def _update_packet_statistics(
    flow,
    packet_size
):

    # --------------------------------------------------------
    # General packet statistics
    # --------------------------------------------------------

    flow["sum_packet_size"] += packet_size

    flow[
        "sum_packet_size_squared"
    ] += packet_size * packet_size

    if (
        flow["min_packet_size"] is None
        or packet_size < flow[
            "min_packet_size"
        ]
    ):

        flow["min_packet_size"] = packet_size

    if (
        flow["max_packet_size"] is None
        or packet_size > flow[
            "max_packet_size"
        ]
    ):

        flow["max_packet_size"] = packet_size


def _update_direction_statistics(
    flow,
    direction,
    packet_size
):

    # ========================================================
    # FORWARD
    # ========================================================

    if direction == "fwd":

        # ----------------------------------------------------
        # Packet size min/max
        # ----------------------------------------------------

        if (
            flow["fwd_min_packet_size"] is None
            or packet_size <
            flow["fwd_min_packet_size"]
        ):

            flow[
                "fwd_min_packet_size"
            ] = packet_size


        if (
            flow["fwd_max_packet_size"] is None
            or packet_size >
            flow["fwd_max_packet_size"]
        ):

            flow[
                "fwd_max_packet_size"
            ] = packet_size


        # ----------------------------------------------------
        # Packet size sum / squared sum
        # ----------------------------------------------------

        flow[
            "fwd_sum_packet_size"
        ] += packet_size

        flow[
            "fwd_sum_packet_size_squared"
        ] += packet_size * packet_size


    # ========================================================
    # BACKWARD
    # ========================================================

    else:

        # ----------------------------------------------------
        # Packet size min/max
        # ----------------------------------------------------

        if (
            flow["bwd_min_packet_size"] is None
            or packet_size <
            flow["bwd_min_packet_size"]
        ):

            flow[
                "bwd_min_packet_size"
            ] = packet_size


        if (
            flow["bwd_max_packet_size"] is None
            or packet_size >
            flow["bwd_max_packet_size"]
        ):

            flow[
                "bwd_max_packet_size"
            ] = packet_size


        # ----------------------------------------------------
        # Packet size sum / squared sum
        # ----------------------------------------------------

        flow[
            "bwd_sum_packet_size"
        ] += packet_size

        flow[
            "bwd_sum_packet_size_squared"
        ] += packet_size * packet_size


def _update_iat(
    flow,
    now
):

    previous = flow.get(
        "_last_packet_time"
    )


    if previous is not None:

        iat = (
            now - previous
        ).total_seconds()


        if iat >= 0:

            # =================================================
            # GENERAL FLOW IAT
            # =================================================

            flow[
                "iat_count"
            ] += 1

            flow[
                "iat_sum"
            ] += iat

            flow[
                "iat_sum_squared"
            ] += iat * iat


            if (
                flow["iat_min"] is None
                or iat < flow["iat_min"]
            ):

                flow[
                    "iat_min"
                ] = iat


            if (
                flow["iat_max"] is None
                or iat > flow["iat_max"]
            ):

                flow[
                    "iat_max"
                ] = iat


            # =================================================
            # DIRECTION-SPECIFIC IAT
            # =================================================

            direction = flow.get(
                "_last_direction"
            )


            if direction == "fwd":

                flow[
                    "fwd_iat_count"
                ] += 1

                flow[
                    "fwd_iat_sum"
                ] += iat

                flow[
                    "fwd_iat_sum_squared"
                ] += iat * iat


                if (
                    flow["fwd_iat_min"]
                    is None
                    or iat <
                    flow["fwd_iat_min"]
                ):

                    flow[
                        "fwd_iat_min"
                    ] = iat


                if (
                    flow["fwd_iat_max"]
                    is None
                    or iat >
                    flow["fwd_iat_max"]
                ):

                    flow[
                        "fwd_iat_max"
                    ] = iat


            elif direction == "bwd":

                flow[
                    "bwd_iat_count"
                ] += 1

                flow[
                    "bwd_iat_sum"
                ] += iat

                flow[
                    "bwd_iat_sum_squared"
                ] += iat * iat


                if (
                    flow["bwd_iat_min"]
                    is None
                    or iat <
                    flow["bwd_iat_min"]
                ):

                    flow[
                        "bwd_iat_min"
                    ] = iat


                if (
                    flow["bwd_iat_max"]
                    is None
                    or iat >
                    flow["bwd_iat_max"]
                ):

                    flow[
                        "bwd_iat_max"
                    ] = iat


    flow[
        "_last_packet_time"
    ] = now

# ============================================================
# ACTIVE / IDLE STATISTICS
# ============================================================

def _update_active_idle(
    flow,
    now
):

    previous = flow.get(
        "_last_activity_time"
    )

    if previous is None:

        flow[
            "_active_start"
        ] = now

        flow[
            "_last_activity_time"
        ] = now

        return

    gap = (
        now - previous
    ).total_seconds()

    if gap < 0:

        gap = 0.0

    threshold = _safe_float(
        flow.get(
            "_idle_threshold",
            1.0
        ),
        1.0
    )

    # --------------------------------------------------------
    # Idle boundary
    # --------------------------------------------------------

    if gap >= threshold:

        active_start = flow.get(
            "_active_start"
        )

        if active_start is not None:

            active_duration = (
                previous -
                active_start
            ).total_seconds()

            if active_duration >= 0:

                flow[
                    "active_count"
                ] += 1

                flow[
                    "active_sum"
                ] += active_duration

                flow[
                    "active_sum_squared"
                ] += (
                    active_duration
                    *
                    active_duration
                )

                if (
                    flow["active_min"] is None
                    or active_duration <
                    flow["active_min"]
                ):

                    flow[
                        "active_min"
                    ] = active_duration

                if (
                    flow["active_max"] is None
                    or active_duration >
                    flow["active_max"]
                ):

                    flow[
                        "active_max"
                    ] = active_duration

        # ----------------------------------------------------
        # Record idle period
        # ----------------------------------------------------

        flow[
            "idle_count"
        ] += 1

        flow[
            "idle_sum"
        ] += gap

        flow[
            "idle_sum_squared"
        ] += gap * gap

        if (
            flow["idle_min"] is None
            or gap < flow["idle_min"]
        ):

            flow[
                "idle_min"
            ] = gap

        if (
            flow["idle_max"] is None
            or gap > flow["idle_max"]
        ):

            flow[
                "idle_max"
            ] = gap

        flow[
            "_active_start"
        ] = now

    flow[
        "_last_activity_time"
    ] = now


# ============================================================
# UPDATE FLOW
# ============================================================

def update_flow(packet_info):

    with _flow_lock:

        # ----------------------------------------------------
        # Periodic cleanup
        # ----------------------------------------------------

        cleanup_expired_flows()

        # ----------------------------------------------------
        # Source behavior
        # ----------------------------------------------------

        scan_behavior = (
            _update_source_behavior(
                packet_info
            )
        )

        # ----------------------------------------------------
        # FLOW KEYS
        # ----------------------------------------------------

        forward_key = (
            packet_info["src_ip"],
            packet_info["dst_ip"],
            packet_info["src_port"],
            packet_info["dst_port"],
            packet_info["transport"]
        )

        reverse_key = (
            packet_info["dst_ip"],
            packet_info["src_ip"],
            packet_info["dst_port"],
            packet_info["src_port"],
            packet_info["transport"]
        )

        # ----------------------------------------------------
        # Direction
        # ----------------------------------------------------

        if reverse_key in flows:

            key = reverse_key
            direction = "bwd"

        else:

            key = forward_key
            direction = "fwd"

        flow = flows[key]

        # ----------------------------------------------------
        # PACKET METADATA
        # ----------------------------------------------------

        try:

            destination_port = int(
                packet_info.get(
                    "dst_port",
                    0
                )
                or 0
            )

        except (
            TypeError,
            ValueError
        ):

            destination_port = 0

        flow["destination_port"] = (
            destination_port
        )

        header_length = packet_info.get(
            "transport_header_length",
            0
        )

        try:

            header_length = int(
                header_length or 0
            )

        except (
            TypeError,
            ValueError
        ):

            header_length = 0

        tcp_window = packet_info.get(
            "tcp_window",
            0
        )

        try:

            tcp_window = int(
                tcp_window or 0
            )

        except (
            TypeError,
            ValueError
        ):

            tcp_window = 0

        tcp_segment_size = packet_info.get(
            "tcp_segment_size",
            0
        )

        try:

            tcp_segment_size = int(
                tcp_segment_size or 0
            )

        except (
            TypeError,
            ValueError
        ):

            tcp_segment_size = 0

        # ----------------------------------------------------
        # Store directional metadata
        # ----------------------------------------------------

        if direction == "fwd":

            flow["fwd_header_length"] += (
                header_length
            )

            if flow[
                "init_win_bytes_forward"
            ] == 0:

                flow[
                    "init_win_bytes_forward"
                ] = tcp_window

            if (
                flow["min_seg_size_forward"] == 0
                or (
                    tcp_segment_size > 0
                    and tcp_segment_size <
                    flow["min_seg_size_forward"]
                )
            ):

                if tcp_segment_size > 0:

                    flow[
                        "min_seg_size_forward"
                    ] = tcp_segment_size

            if tcp_segment_size > 0:

                flow[
                    "fwd_data_packet_count"
                ] += 1

        else:

            flow["bwd_header_length"] += (
                header_length
            )

            if flow[
                "init_win_bytes_backward"
            ] == 0:

                flow[
                    "init_win_bytes_backward"
                ] = tcp_window

        now = datetime.now()

        # ----------------------------------------------------
        # ACTIVE / IDLE TIMING
        # ----------------------------------------------------

        _update_active_idle(
            flow,
            now
        )

        # ----------------------------------------------------
        # Initialize flow
        # ----------------------------------------------------

        if flow["start_time"] is None:

            flow["src_ip"] = (
                packet_info["src_ip"]
            )

            flow["dst_ip"] = (
                packet_info["dst_ip"]
            )

            flow["src_port"] = (
                packet_info["src_port"]
            )

            flow["dst_port"] = (
                packet_info["dst_port"]
            )

            flow["transport"] = (
                packet_info["transport"]
            )

            flow["start_time"] = now

        # ----------------------------------------------------
        # IAT
        # ----------------------------------------------------

        _update_iat(
            flow,
            now
        )

        flow["last_seen"] = now

        # ----------------------------------------------------
        # Packet size
        # ----------------------------------------------------

        packet_size = packet_info.get(
            "packet_size",
            0
        )

        try:
            packet_size = int(
                packet_size
            )
        except (
            TypeError,
            ValueError
        ):
            packet_size = 0

        if packet_size < 0:
            packet_size = 0

        # ----------------------------------------------------
        # TOKEN CONTROL
        # ----------------------------------------------------

        packet_allowed = _consume_token(
            flow["packet_bucket"],
            1
        )

        byte_allowed = _consume_token(
            flow["byte_bucket"],
            packet_size
        )

        if not packet_allowed:

            flow[
                "packet_token_exceeded"
            ] += 1

        if not byte_allowed:

            flow[
                "byte_token_exceeded"
            ] += 1

        # ----------------------------------------------------
        # General statistics
        # ----------------------------------------------------

        flow["packet_count"] += 1

        flow["total_bytes"] += (
            packet_size
        )

        _update_packet_statistics(
            flow,
            packet_size
        )

        # ----------------------------------------------------
        # Direction statistics
        # ----------------------------------------------------

        if direction == "fwd":

            flow[
                "fwd_packet_count"
            ] += 1

            flow["fwd_bytes"] += (
                packet_size
            )

        else:

            flow[
                "bwd_packet_count"
            ] += 1

            flow["bwd_bytes"] += (
                packet_size
            )

        _update_direction_statistics(
            flow,
            direction,
            packet_size
        )

        flow["_last_direction"] = (
            direction
        )

        # ----------------------------------------------------
        # TCP FLAGS
        # ----------------------------------------------------

        flags = packet_info.get(
            "flags",
            []
        )
        # Normalize flags

        if not isinstance(
            flags,
            (list, tuple, set)
        ):

            flags = []

        flags = set(
            str(flag).upper()
            for flag in flags
        )

        if "S" in flags:
            flow["syn_count"] += 1

        if "A" in flags:
            flow["ack_count"] += 1

        if "R" in flags:
            flow["rst_count"] += 1

        if "F" in flags:
            flow["fin_count"] += 1

        if "P" in flags:

            flow["psh_count"] += 1

            if direction == "fwd":
                flow["fwd_psh_flags"] += 1
            else:
                flow["bwd_psh_flags"] += 1

        if "U" in flags:

            flow["urg_count"] += 1

            if direction == "fwd":
                flow["fwd_urg_flags"] += 1
            else:
                flow["bwd_urg_flags"] += 1

        if "C" in flags:
            flow["cwe_flag_count"] += 1

        if "E" in flags:
            flow["ece_flag_count"] += 1
                # ----------------------------------------------------
        # SOURCE-WIDE SCAN METRICS
        #
        # These values represent the accumulated behavior of
        # the source IP across its scan window.
        #
        # Keep these separate from the flow-local metrics below.
        # ----------------------------------------------------

        flow[
            "source_scan_unique_ports"
        ] = int(
            scan_behavior.get(
                "unique_ports",
                0
            )
        )

        flow[
            "source_scan_attempts"
        ] = int(
            scan_behavior.get(
                "attempts",
                0
            )
        )

        flow[
            "source_scan_syn_count"
        ] = int(
            scan_behavior.get(
                "syn_count",
                0
            )
        )

        # ----------------------------------------------------
        # FLOW-LOCAL SCAN METRICS
        #
        # IMPORTANT:
        # scan_behavior contains SOURCE-level statistics.
        # Do NOT copy those accumulated source counters into
        # every flow.
        #
        # Only the current TCP SYN flow receives scan evidence.
        # This prevents an unrelated HTTPS connection from
        # inheriting an earlier port scan.
        # ----------------------------------------------------

        current_is_tcp = (
            str(
                packet_info.get(
                    "transport",
                    ""
                )
                or ""
            ).upper()
            == "TCP"
        )

        current_flags = packet_info.get(
            "flags",
            []
        )

        if not isinstance(
            current_flags,
            (list, tuple, set)
        ):
            current_flags = []

        current_flags = set(
            str(flag).upper()
            for flag in current_flags
        )

        current_is_syn = (
            current_is_tcp
            and "S" in current_flags
            and "A" not in current_flags
        )

        # ----------------------------------------------------
        # Only SYN packets contribute local scan evidence.
        # ----------------------------------------------------

        if current_is_syn:

            flow[
                "scan_unique_ports"
            ] = 1

            flow[
                "scan_attempts"
            ] = 1

            flow[
                "scan_syn_count"
            ] = 1

        else:

            flow[
                "scan_unique_ports"
            ] = 0

            flow[
                "scan_attempts"
            ] = 0

            flow[
                "scan_syn_count"
            ] = 0

        # ----------------------------------------------------
        # TOKEN STATUS
        # ----------------------------------------------------

        flow[
            "packet_tokens_remaining"
        ] = flow[
            "packet_bucket"
        ]["tokens"]

        flow[
            "byte_tokens_remaining"
        ] = flow[
            "byte_bucket"
        ]["tokens"]

        flow[
            "scan_tokens_allowed"
        ] = scan_behavior[
            "scan_token_allowed"
        ]

        return key, flow