import time
import json
import urllib.request
from datetime import datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

from detection.netflow_feature_extractor import NetFlowFeatureExtractor
from detection.ai_detector import AIDetector
from bots.learning_bot import LearningBot
from bots.guardian.guardian_bot import GuardianBot


# ============================================================
# CONFIGURATION
# ============================================================

DASHBOARD_URL = "http://127.0.0.1:5001"

extractor = NetFlowFeatureExtractor()
ai_detector = AIDetector()
learning_bot = LearningBot()
guardian = GuardianBot()


# ============================================================
# SEND SECURITY EVENT TO DASHBOARD
# ============================================================

def send_to_dashboard(event):

    url = f"{DASHBOARD_URL}/api/simulation/event"

    data = json.dumps(event).encode("utf-8")

    request = urllib.request.Request(
        url,
        data=data,
        headers={
            "Content-Type": "application/json"
        },
        method="POST"
    )

    try:

        with urllib.request.urlopen(
            request,
            timeout=5
        ) as response:

            result = json.loads(
                response.read().decode("utf-8")
            )

            if result.get("success"):
                print("📊 Dashboard event sent")
            else:
                print("❌ Dashboard rejected event")

    except Exception as e:

        print(
            "❌ Dashboard connection failed:",
            e
        )


# ============================================================
# SEND TRAFFIC EVENT TO DASHBOARD
# ============================================================

def send_traffic_to_dashboard(packet):

    url = f"{DASHBOARD_URL}/api/simulation/traffic"

    data = json.dumps(packet).encode("utf-8")

    request = urllib.request.Request(
        url,
        data=data,
        headers={
            "Content-Type": "application/json"
        },
        method="POST"
    )

    try:

        with urllib.request.urlopen(
            request,
            timeout=5
        ) as response:

            result = json.loads(
                response.read().decode("utf-8")
            )

            if result.get("success"):
                print("📡 Traffic sent to dashboard")

    except Exception as e:

        print(
            "❌ Traffic connection failed:",
            e
        )


# ============================================================
# CREATE SIMULATED DDOS FLOW
# ============================================================

def create_ddos_flow():

    now = datetime.now()

    # ========================================================
    # CONTROLLED CICIDS-STYLE DDOS FLOW
    # ========================================================
    #
    # These values intentionally approximate the statistical
    # characteristics observed in the CICIDS2017 DDoS dataset.
    #
    # IMPORTANT:
    # "ground_truth" is the label of this controlled simulation.
    # It is NOT the Random Forest prediction.
    # ========================================================

    duration = 0.170061

    packet_count = 9

    fwd_packet_count = 4
    bwd_packet_count = 5

    destination_port = 80

    # Small forward request packets.
    fwd_bytes = 32

    # Larger backward HTTP response packets.
    bwd_bytes = 11601

    total_bytes = (
        fwd_bytes
        + bwd_bytes
    )

    # ========================================================
    # PACKET-LENGTH STATISTICS
    # ========================================================

    fwd_min_packet_size = 6.0
    fwd_max_packet_size = 20.0
    fwd_mean_packet_size = (
        fwd_bytes / fwd_packet_count
    )

    bwd_min_packet_size = 0.0
    bwd_max_packet_size = 2920.0
    bwd_mean_packet_size = (
        bwd_bytes / bwd_packet_count
    )

    min_packet_size = min(
        fwd_min_packet_size,
        bwd_min_packet_size
    )

    max_packet_size = max(
        fwd_max_packet_size,
        bwd_max_packet_size
    )

    # Approximate variance values consistent with
    # small forward packets and larger backward packets.
    fwd_variance = 30.0
    bwd_variance = 500000.0

    fwd_sum_squared = (
        fwd_packet_count
        * (
            fwd_mean_packet_size ** 2
            + fwd_variance
        )
    )

    bwd_sum_squared = (
        bwd_packet_count
        * (
            bwd_mean_packet_size ** 2
            + bwd_variance
        )
    )

    sum_packet_size_squared = (
        fwd_sum_squared
        + bwd_sum_squared
    )

    # ========================================================
    # IAT STATISTICS
    # ========================================================
    #
    # Internal simulator time remains in seconds.
    # NetFlowFeatureExtractor converts temporal ML features
    # to CICIDS microseconds at the extraction boundary.
    # ========================================================

    iat_count = packet_count - 1

    # Total IAT approximately equals the flow duration.
    iat_sum = duration

    average_iat = (
        iat_sum / iat_count
        if iat_count > 0
        else 0.0
    )

    iat_variance = (
        average_iat * 0.50
    ) ** 2

    iat_sum_squared = (
        iat_count
        * (
            average_iat ** 2
            + iat_variance
        )
    )

    iat_min = average_iat * 0.50
    iat_max = average_iat * 1.50

    # Directional IAT.
    fwd_iat_count = fwd_packet_count - 1
    bwd_iat_count = bwd_packet_count - 1

    fwd_iat_sum = (
        duration
        * (
            fwd_iat_count
            / max(iat_count, 1)
        )
    )

    bwd_iat_sum = (
        duration
        * (
            bwd_iat_count
            / max(iat_count, 1)
        )
    )

    fwd_iat_mean = (
        fwd_iat_sum / fwd_iat_count
        if fwd_iat_count > 0
        else 0.0
    )

    bwd_iat_mean = (
        bwd_iat_sum / bwd_iat_count
        if bwd_iat_count > 0
        else 0.0
    )

    fwd_iat_variance = (
        fwd_iat_mean * 0.50
    ) ** 2

    bwd_iat_variance = (
        bwd_iat_mean * 0.50
    ) ** 2

    fwd_iat_sum_squared = (
        fwd_iat_count
        * (
            fwd_iat_mean ** 2
            + fwd_iat_variance
        )
    )

    bwd_iat_sum_squared = (
        bwd_iat_count
        * (
            bwd_iat_mean ** 2
            + bwd_iat_variance
        )
    )

    # ========================================================
    # TCP METADATA
    # ========================================================

    ip_header_length = 20
    tcp_header_length = 20

    transport_header_length = (
        ip_header_length
        + tcp_header_length
    )

    fwd_header_length = (
        fwd_packet_count
        * transport_header_length
    )

    bwd_header_length = (
        bwd_packet_count
        * transport_header_length
    )

    # CICIDS DDoS samples commonly contain small initial
    # forward windows such as 256 or 8192.
    init_win_bytes_forward = 256
    init_win_bytes_backward = 229

    min_seg_size_forward = 20

    # Number of forward packets carrying application data.
    fwd_data_packet_count = 3

    # ========================================================
    # TCP FLAGS
    # ========================================================
    #
    # Keep these conservative rather than inventing hundreds
    # of SYN packets that are unlike the training distribution.
    # ========================================================

    syn_count = 0
    ack_count = 1
    rst_count = 0
    fin_count = 0
    psh_count = 0
    urg_count = 0

    fwd_psh_flags = 0
    bwd_psh_flags = 0
    fwd_urg_flags = 0
    bwd_urg_flags = 0

    cwe_flag_count = 0
    ece_flag_count = 0

    # ========================================================
    # ACTIVE / IDLE
    # ========================================================

    active_count = 1
    active_sum = duration
    active_sum_squared = (
        duration * duration
    )
    active_min = duration
    active_max = duration

    idle_count = 0
    idle_sum = 0.0
    idle_sum_squared = 0.0
    idle_min = None
    idle_max = None

    # ========================================================
    # SOURCE / SCAN METRICS
    # ========================================================

    scan_unique_ports = 0
    scan_attempts = 0
    scan_syn_count = 0

    source_scan_unique_ports = 0
    source_scan_attempts = 0
    source_scan_syn_count = 0

    # ========================================================
    # RETURN COHERENT FLOW STATE
    # ========================================================

    return {

        "src_ip": "10.10.10.50",
        "dst_ip": "192.168.29.198",

        "src_port": 49152,
        "dst_port": destination_port,

        "transport": "TCP",

        "destination_port": destination_port,

        "start_time": now,

        "last_seen":
            now + timedelta(seconds=duration),

        "packet_count": packet_count,
        "total_bytes": total_bytes,

        "fwd_packet_count":
            fwd_packet_count,

        "bwd_packet_count":
            bwd_packet_count,

        "fwd_bytes": fwd_bytes,
        "bwd_bytes": bwd_bytes,

        "min_packet_size":
            min_packet_size,

        "max_packet_size":
            max_packet_size,

        "sum_packet_size":
            total_bytes,

        "sum_packet_size_squared":
            sum_packet_size_squared,

        "fwd_min_packet_size":
            fwd_min_packet_size,

        "fwd_max_packet_size":
            fwd_max_packet_size,

        "fwd_sum_packet_size":
            fwd_bytes,

        "fwd_sum_packet_size_squared":
            fwd_sum_squared,

        "bwd_min_packet_size":
            bwd_min_packet_size,

        "bwd_max_packet_size":
            bwd_max_packet_size,

        "bwd_sum_packet_size":
            bwd_bytes,

        "bwd_sum_packet_size_squared":
            bwd_sum_squared,

        "syn_count": syn_count,
        "ack_count": ack_count,
        "rst_count": rst_count,
        "fin_count": fin_count,
        "psh_count": fwd_psh_flags,
        "urg_count": urg_count,

        "fwd_psh_flags":
            fwd_psh_flags,

        "bwd_psh_flags":
            bwd_psh_flags,

        "fwd_urg_flags":
            fwd_urg_flags,

        "bwd_urg_flags":
            bwd_urg_flags,

        "cwe_flag_count":
            cwe_flag_count,

        "ece_flag_count":
            ece_flag_count,

        "iat_count": iat_count,
        "iat_sum": iat_sum,
        "iat_sum_squared":
            iat_sum_squared,

        "iat_min": iat_min,
        "iat_max": iat_max,

        "fwd_iat_count":
            fwd_iat_count,

        "fwd_iat_sum":
            fwd_iat_sum,

        "fwd_iat_sum_squared":
            fwd_iat_sum_squared,

        "fwd_iat_min":
            fwd_iat_mean * 0.50,

        "fwd_iat_max":
            fwd_iat_mean * 1.50,

        "bwd_iat_count":
            bwd_iat_count,

        "bwd_iat_sum":
            bwd_iat_sum,

        "bwd_iat_sum_squared":
            bwd_iat_sum_squared,

        "bwd_iat_min":
            bwd_iat_mean * 0.50,

        "bwd_iat_max":
            bwd_iat_mean * 1.50,

        "fwd_header_length":
            fwd_header_length,

        "bwd_header_length":
            bwd_header_length,

        "init_win_bytes_forward":
            init_win_bytes_forward,

        "init_win_bytes_backward":
            init_win_bytes_backward,

        "min_seg_size_forward":
            min_seg_size_forward,

        "fwd_data_packet_count":
            fwd_data_packet_count,

        "active_count":
            active_count,

        "active_sum":
            active_sum,

        "active_sum_squared":
            active_sum_squared,

        "active_min":
            active_min,

        "active_max":
            active_max,

        "idle_count":
            idle_count,

        "idle_sum":
            idle_sum,

        "idle_sum_squared":
            idle_sum_squared,

        "idle_min":
            idle_min,

        "idle_max":
            idle_max,

        "scan_unique_ports":
            scan_unique_ports,

        "scan_attempts":
            scan_attempts,

        "scan_syn_count":
            scan_syn_count,

        "source_scan_unique_ports":
            source_scan_unique_ports,

        "source_scan_attempts":
            source_scan_attempts,

        "source_scan_syn_count":
            source_scan_syn_count,

        # Controlled simulation ground truth.
        # This is NOT the model prediction.
        "ground_truth": "DDoS"
    }


# ============================================================
# CREATE MULTI-ATTACK SIMULATION FLOWS
# ============================================================
#
# The original create_ddos_flow() remains unchanged.
#
# These profiles reuse the same coherent flow-state schema
# and modify only the behavioural characteristics required
# for each controlled simulation.
#
# IMPORTANT:
# ground_truth = independently known simulation label.
# It is NEVER used as the Random Forest prediction.
# ============================================================

def create_attack_flow(attack_type):

    attack_type = str(attack_type).strip().upper()

    if attack_type == "DDOS":
        return create_ddos_flow()

    # Start from the known-good CICIDS-style structure.
    flow = create_ddos_flow()

    now = datetime.now()

    # --------------------------------------------------------
    # COMMON ADDRESSING
    # --------------------------------------------------------

    flow["start_time"] = now

    flow["src_ip"] = "10.10.10.60"
    flow["dst_ip"] = "192.168.29.198"

    flow["src_port"] = 50000
    flow["dst_port"] = 80
    flow["destination_port"] = 80
    flow["transport"] = "TCP"

    # --------------------------------------------------------
    # BENIGN WEB TRAFFIC
    # --------------------------------------------------------

    if attack_type == "BENIGN":

        duration = 1.20

        flow.update({

            "packet_count": 12,
            "total_bytes": 4200,

            "fwd_packet_count": 6,
            "bwd_packet_count": 6,

            "fwd_bytes": 1800,
            "bwd_bytes": 2400,

            "min_packet_size": 40.0,
            "max_packet_size": 600.0,

            "sum_packet_size": 4200.0,
            "sum_packet_size_squared": 1_650_000.0,

            "fwd_min_packet_size": 40.0,
            "fwd_max_packet_size": 400.0,
            "fwd_sum_packet_size": 1800.0,
            "fwd_sum_packet_size_squared": 650_000.0,

            "bwd_min_packet_size": 60.0,
            "bwd_max_packet_size": 600.0,
            "bwd_sum_packet_size": 2400.0,
            "bwd_sum_packet_size_squared": 1_000_000.0,

            "syn_count": 1,
            "ack_count": 10,
            "rst_count": 0,
            "fin_count": 1,
            "psh_count": 2,
            "urg_count": 0,

            "fwd_psh_flags": 1,
            "bwd_psh_flags": 1,

            "fwd_urg_flags": 0,
            "bwd_urg_flags": 0,

            "cwe_flag_count": 0,
            "ece_flag_count": 0,

            "init_win_bytes_forward": 8192,
            "init_win_bytes_backward": 8192,

            "min_seg_size_forward": 20,

            "fwd_data_packet_count": 5,

            "scan_unique_ports": 0,
            "scan_attempts": 0,
            "scan_syn_count": 0,

            "source_scan_unique_ports": 0,
            "source_scan_attempts": 0,
            "source_scan_syn_count": 0,

            "ground_truth": "BENIGN"

        })

    # --------------------------------------------------------
    # PORT SCAN
    # --------------------------------------------------------

    elif attack_type == "PORTSCAN":

        # CICIDS2017-style PortScan flow.
        # The individual flow is extremely short and small.
        # Scan counters represent the wider scanning activity.

        duration = 0.000047

        flow.update({

            "src_ip": "10.10.10.70",
            "dst_ip": "192.168.29.198",

            "src_port": 41000,
            "dst_port": 3690,
            "destination_port": 3690,

            "packet_count": 2,
            "total_bytes": 6,

            "fwd_packet_count": 1,
            "bwd_packet_count": 1,

            "fwd_bytes": 0,
            "bwd_bytes": 6,

            "min_packet_size": 0.0,
            "max_packet_size": 6.0,

            "sum_packet_size": 6.0,
            "sum_packet_size_squared": 36.0,

            "fwd_min_packet_size": 0.0,
            "fwd_max_packet_size": 0.0,
            "fwd_sum_packet_size": 0.0,
            "fwd_sum_packet_size_squared": 0.0,

            "bwd_min_packet_size": 6.0,
            "bwd_max_packet_size": 6.0,
            "bwd_sum_packet_size": 6.0,
            "bwd_sum_packet_size_squared": 36.0,

            "syn_count": 0,
            "ack_count": 0,
            "rst_count": 0,
            "fin_count": 0,
            "psh_count": 1,
            "urg_count": 0,

            "fwd_psh_flags": 0,
            "bwd_psh_flags": 1,

            "fwd_urg_flags": 0,
            "bwd_urg_flags": 0,

            "cwe_flag_count": 0,
            "ece_flag_count": 0,

            "init_win_bytes_forward": 29200,
            "init_win_bytes_backward": 0,

            "min_seg_size_forward": 40,

            "fwd_data_packet_count": 0,

            "scan_unique_ports": 32,
            "scan_attempts": 32,
            "scan_syn_count": 0,

            "source_scan_unique_ports": 32,
            "source_scan_attempts": 32,
            "source_scan_syn_count": 0,

            "ground_truth": "PortScan"

        })

    # --------------------------------------------------------
    # DoS
    # --------------------------------------------------------

    elif attack_type == "DOS":

        # CICIDS2017 DoS Hulk-style flow.
        # Long duration + small forward traffic + large
        # backward response traffic.

        duration = 84.929190

        flow.update({

            "src_ip": "10.10.10.80",
            "dst_ip": "192.168.29.198",

            "src_port": 45000,
            "dst_port": 80,
            "destination_port": 80,

            "packet_count": 12,
            "total_bytes": 11929,

            "fwd_packet_count": 6,
            "bwd_packet_count": 6,

            "fwd_bytes": 334,
            "bwd_bytes": 11595,

            "min_packet_size": 0.0,
            "max_packet_size": 4344.0,

            "sum_packet_size": 11929.0,
            "sum_packet_size_squared": 45264542.5,

            "fwd_min_packet_size": 0.0,
            "fwd_max_packet_size": 325.0,
            "fwd_sum_packet_size": 334.0,
            "fwd_sum_packet_size_squared": 105706.0,

            "bwd_min_packet_size": 0.0,
            "bwd_max_packet_size": 4344.0,
            "bwd_sum_packet_size": 11595.0,
            "bwd_sum_packet_size_squared": 45158836.5,

            "syn_count": 0,
            "ack_count": 1,
            "rst_count": 0,
            "fin_count": 0,
            "psh_count": 0,
            "urg_count": 0,

            "fwd_psh_flags": 0,
            "bwd_psh_flags": 0,

            "fwd_urg_flags": 0,
            "bwd_urg_flags": 0,

            "cwe_flag_count": 0,
            "ece_flag_count": 0,

            "init_win_bytes_forward": 251,
            "init_win_bytes_backward": 235,

            "min_seg_size_forward": 32,

            "fwd_data_packet_count": 1,

            "scan_unique_ports": 0,
            "scan_attempts": 0,
            "scan_syn_count": 0,

            "source_scan_unique_ports": 0,
            "source_scan_attempts": 0,
            "source_scan_syn_count": 0,

            "ground_truth": "DoS Hulk"

        })

    # --------------------------------------------------------
    # BRUTE FORCE
    # --------------------------------------------------------

    elif attack_type == "BRUTE FORCE":

        # CICIDS2017 SSH-Patator-style flow.

        duration = 2.475285

        flow.update({

            "src_ip": "10.10.10.90",
            "dst_ip": "192.168.29.198",

            "src_port": 42000,
            "dst_port": 22,
            "destination_port": 22,

            "packet_count": 24,
            "total_bytes": 3137,

            "fwd_packet_count": 13,
            "bwd_packet_count": 11,

            "fwd_bytes": 1128,
            "bwd_bytes": 2009,

            "min_packet_size": 0.0,
            "max_packet_size": 976.0,

            "sum_packet_size": 3137.0,
            "sum_packet_size_squared": 2350205.413764461,

            "fwd_min_packet_size": 0.0,
            "fwd_max_packet_size": 640.0,
            "fwd_sum_packet_size": 1128.0,
            "fwd_sum_packet_size_squared": 534654.3590754037,

            "bwd_min_packet_size": 0.0,
            "bwd_max_packet_size": 976.0,
            "bwd_sum_packet_size": 2009.0,
            "bwd_sum_packet_size_squared": 1815551.0546890572,

        # CICIDS2017 SSH-Patator aggregate packet-length
        # statistics from the reference flow.
        #
        # These are kept separately from directional byte
        # totals because CICIDS aggregate packet-length
        # statistics do not equal total flow bytes / packets.
        "reference_packet_length_mean": 125.48,
        "reference_packet_length_std": 273.1972913,
        "reference_packet_length_variance": 74636.76,
        "reference_down_up_ratio": 0.0,

            "syn_count": 0,
            "ack_count": 0,
            "rst_count": 0,
            "fin_count": 0,
            "psh_count": 0,
            "urg_count": 0,

            "fwd_psh_flags": 0,
            "bwd_psh_flags": 0,

            "fwd_urg_flags": 0,
            "bwd_urg_flags": 0,

            "cwe_flag_count": 0,
            "ece_flag_count": 0,

            "init_win_bytes_forward": 29200,
            "init_win_bytes_backward": 247,

            "min_seg_size_forward": 32,

            "fwd_data_packet_count": 6,

            "scan_unique_ports": 0,
            "scan_attempts": 0,
            "scan_syn_count": 0,

            "source_scan_unique_ports": 0,
            "source_scan_attempts": 0,
            "source_scan_syn_count": 0,

            "ground_truth": "SSH-Patator"

        })

    else:

        raise ValueError(
            f"Unsupported simulation attack type: {attack_type}"
        )

    # --------------------------------------------------------
    # Rebuild temporal state coherently.
    # --------------------------------------------------------

    packet_count = float(flow["packet_count"])

    iat_count = max(
        0,
        int(packet_count) - 1
    )

    flow["last_seen"] = (
        now +
        timedelta(seconds=duration)
    )

    # --------------------------------------------------------
    # Generate a non-uniform IAT distribution.
    #
    # The values are normalized so their sum is exactly the
    # configured flow duration. This prevents artificial
    # zero-variance IAT features.
    # --------------------------------------------------------

    def _build_iat_stats(total_duration, count, shape):

        if count <= 0:
            return {
                "count": 0,
                "sum": 0.0,
                "sum_squared": 0.0,
                "min": 0.0,
                "max": 0.0,
            }

        weights = list(shape)

        if len(weights) != count:
            weights = [
                1.0 + (
                    index / max(count - 1, 1)
                )
                for index in range(count)
            ]

        weight_sum = sum(weights)

        values = [
            total_duration *
            weight /
            weight_sum
            for weight in weights
        ]

        return {
            "count": count,
            "sum": sum(values),
            "sum_squared": sum(
                value * value
                for value in values
            ),
            "min": min(values),
            "max": max(values),
        }


    def _build_exact_iat_stats(values):

        values = [
            float(value)
            for value in values
        ]

        if not values:
            return {
                "count": 0,
                "sum": 0.0,
                "sum_squared": 0.0,
                "min": 0.0,
                "max": 0.0,
            }

        return {
            "count": len(values),
            "sum": sum(values),
            "sum_squared": sum(
                value * value
                for value in values
            ),
            "min": min(values),
            "max": max(values),
        }


    # Flow-level timing distribution.
    if attack_type == "DOS":

        flow_iat = _build_iat_stats(
            duration,
            iat_count,
            [0.0001, 0.0002, 0.0004, 0.001,
             0.002, 0.004, 0.008, 0.016,
             0.032, 0.064, 1.0]
        )

    elif attack_type == "BRUTE FORCE":

        # SSH-Patator reference-flow IAT distribution.
        #
        # These are exact interval values rather than normalized
        # shape weights. They reproduce the reference flow's
        # aggregate timing characteristics.

        # Reference values are in microseconds.
        # Convert to seconds because the simulator flow state
        # stores temporal statistics in seconds. The extractor
        # converts them back to CICIDS microseconds.
        flow_iat = _build_exact_iat_stats(
            value / 1_000_000.0
            for value in [
                389.0,
                2280021.0,
                79577.924506877127,
                12810.786165902542,
                12810.786165902542,
                12810.786165902542,
                12810.786165902542,
                12810.786165902542,
                12810.786165902542,
                12810.786165902542,
                12810.786165902542,
                12810.786165902542,
            ]
        )

    else:

        flow_iat = _build_iat_stats(
            duration,
            iat_count,
            [1.0] * iat_count
        )

    flow["iat_count"] = flow_iat["count"]
    flow["iat_sum"] = flow_iat["sum"]
    flow["iat_sum_squared"] = flow_iat["sum_squared"]
    flow["iat_min"] = flow_iat["min"]
    flow["iat_max"] = flow_iat["max"]

    # --------------------------------------------------------
    # Directional IAT statistics.
    #
    # Keep the existing 50/50 directional duration convention
    # but introduce non-zero variance.
    # --------------------------------------------------------

    flow["fwd_iat_count"] = max(
        0,
        int(flow["fwd_packet_count"]) - 1
    )

    flow["bwd_iat_count"] = max(
        0,
        int(flow["bwd_packet_count"]) - 1
    )

    if attack_type == "BRUTE FORCE":

        # Jointly occurring SSH-Patator reference-flow timing.
        #
        # Real reference:
        #   Flow Duration   = 2,475,285 us
        #   Fwd IAT Total   = 2,475,285 us
        #   Bwd IAT Total   = 2,374,289 us
        #
        # Keep these totals independent because forward and
        # backward packet timing is not necessarily symmetric.
        fwd_directional_duration = duration
        bwd_directional_duration = 2.374289

    else:

        directional_duration = duration * 0.5
        fwd_directional_duration = directional_duration
        bwd_directional_duration = directional_duration

    if attack_type == "DOS":

        fwd_shape = [
            0.0001,
            0.0003,
            0.001,
            0.01,
            1.0
        ]

        bwd_shape = [
            0.001,
            0.002,
            0.01,
            0.05,
            1.0
        ]

    elif attack_type == "BRUTE FORCE":

        # ====================================================
        # SSH-PATATOR REFERENCE IAT DISTRIBUTION
        # ====================================================
        #
        # These values reproduce the timing characteristics
        # of the jointly occurring CICIDS2017 SSH-Patator
        # reference flow used for this simulation.
        #
        # Forward:
        #   count = 12
        #   total = 2,475,285 us
        #   min   = 389 us
        #   max   = 2,280,021 us
        #
        # Backward:
        #   count = 10
        #   total = 2,374,289 us
        #   min   = 47 us
        #   max   = 2,198,538 us

        fwd_iat_values = [
            389.0,
            2280021.0,
            79577.924506877127,
            12810.786165902542,
            12810.786165902542,
            12810.786165902542,
            12810.786165902542,
            12810.786165902542,
            12810.786165902542,
            12810.786165902542,
            12810.786165902542,
            12810.786165902542,
        ]

        bwd_iat_values = [
            47.0,
            2198538.0,
            87212.315302801260,
            12641.669242456963,
            12641.669242456963,
            12641.669242456963,
            12641.669242456963,
            12641.669242456963,
            12641.669242456963,
            12641.669242456963,
        ]

        fwd_shape = fwd_iat_values
        bwd_shape = bwd_iat_values

    else:

        fwd_shape = [
            1.0
        ] * flow["fwd_iat_count"]

        bwd_shape = [
            1.0
        ] * flow["bwd_iat_count"]

    if attack_type == "BRUTE FORCE":

        # The reference IAT values are stored in microseconds.
        # The simulator flow state uses seconds, so convert
        # immediately before storing the aggregate statistics.
        fwd_iat = _build_exact_iat_stats(
            value / 1_000_000.0
            for value in fwd_iat_values
        )

        bwd_iat = _build_exact_iat_stats(
            value / 1_000_000.0
            for value in bwd_iat_values
        )

    else:

        fwd_iat = _build_iat_stats(
            fwd_directional_duration,
            flow["fwd_iat_count"],
            fwd_shape
        )

        bwd_iat = _build_iat_stats(
            bwd_directional_duration,
            flow["bwd_iat_count"],
            bwd_shape
        )

    flow["fwd_iat_sum"] = fwd_iat["sum"]
    flow["fwd_iat_sum_squared"] = (
        fwd_iat["sum_squared"]
    )
    flow["fwd_iat_min"] = fwd_iat["min"]
    flow["fwd_iat_max"] = fwd_iat["max"]

    flow["bwd_iat_sum"] = bwd_iat["sum"]
    flow["bwd_iat_sum_squared"] = (
        bwd_iat["sum_squared"]
    )
    flow["bwd_iat_min"] = bwd_iat["min"]
    flow["bwd_iat_max"] = bwd_iat["max"]

    # Active / idle period.
    #
    # CICIDS2017 SSH-Patator flows commonly have zero
    # recorded active-period statistics. Keep the synthetic
    # SSH profile consistent with that distribution while
    # preserving the existing active-period model for the
    # other simulation profiles.
    if attack_type == "BRUTE FORCE":

        flow["active_count"] = 0
        flow["active_sum"] = 0.0
        flow["active_sum_squared"] = 0.0
        flow["active_min"] = None
        flow["active_max"] = None

    else:

        flow["active_count"] = 1
        flow["active_sum"] = duration
        flow["active_sum_squared"] = duration ** 2
        flow["active_min"] = duration
        flow["active_max"] = duration

    flow["idle_count"] = 0
    flow["idle_sum"] = 0.0
    flow["idle_sum_squared"] = 0.0
    flow["idle_min"] = None
    flow["idle_max"] = None

    # Header lengths based on TCP/IP headers.
    ip_header_length = 20
    tcp_header_length = 20
    transport_header_length = (
        ip_header_length +
        tcp_header_length
    )

    if attack_type == "BRUTE FORCE":

        # Match the jointly occurring SSH-Patator reference flow.
        flow["fwd_header_length"] = 424
        flow["bwd_header_length"] = 360

    else:

        flow["fwd_header_length"] = (
            int(flow["fwd_packet_count"]) *
            transport_header_length
        )

        flow["bwd_header_length"] = (
            int(flow["bwd_packet_count"]) *
            transport_header_length
        )

    return flow


# ============================================================
# CALCULATE SIMULATION THREAT SCORE
# ============================================================

def calculate_simulation_score(
    features,
    prediction,
    confidence
):

    score = 0.0

    prediction_upper = str(
        prediction
    ).upper()

    # ========================================================
    # AI THREAT EVIDENCE
    # ========================================================

    if prediction_upper == "DDOS":

        score += 40

    elif prediction_upper in (
        "DOS",
        "POSSIBLE DDOS ESCALATION"
    ):

        score += 30

    elif prediction_upper not in (
        "BENIGN",
        "NORMAL",
        "UNKNOWN"
    ):

        score += 20

    # ========================================================
    # AI CONFIDENCE
    # ========================================================

    confidence = max(
        0.0,
        min(float(confidence), 100.0)
    )

    score += (
        confidence * 0.25
    )

    # ========================================================
    # TRAFFIC BEHAVIOUR
    # ========================================================

    flow_packets_per_second = float(
        features.get(
            "Flow Packets/s",
            0.0
        )
    )

    flow_bytes_per_second = float(
        features.get(
            "Flow Bytes/s",
            0.0
        )
    )

    total_fwd_packets = float(
        features.get(
            "Total Fwd Packets",
            0.0
        )
    )

    average_packet_size = float(
        features.get(
            "Average Packet Size",
            0.0
        )
    )

    # Packet-rate evidence

    if flow_packets_per_second > 100:

        score += 15

    elif flow_packets_per_second > 50:

        score += 8

    # Byte-rate evidence

    if flow_bytes_per_second > 100000:

        score += 10

    elif flow_bytes_per_second > 50000:

        score += 5

    # Forward packet-volume evidence

    if total_fwd_packets > 300:

        score += 5

    elif total_fwd_packets > 100:

        score += 3

    # Packet-size evidence

    if average_packet_size > 1200:

        score += 5

    # ========================================================
    # FINAL SCORE
    # ========================================================

    return round(
        min(score, 100.0),
        2
    )


# ============================================================
# CREATE REPRESENTATIVE PACKET
# ============================================================

def create_simulated_packet(stage):

    packet_id = f"SIM-PKT-{uuid4().hex[:8].upper()}"

    timestamp = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    # Simulated network addresses
    source_ip = "10.10.10.50"
    destination_ip = "192.168.29.198"

    source_port = 49152 + stage
    destination_port = 80

    # Simulated payload.
    # This is NOT real captured traffic.
    payload_text = (
        "SIMULATED_DDOS_TRAFFIC"
    )

    payload_hex = payload_text.encode(
        "utf-8"
    ).hex()

    packet = {

        "packet_id": packet_id,

        "stage": stage,

        "time": timestamp,

        # ----------------------------------------------------
        # IP HEADER
        # ----------------------------------------------------

        "ip_header": {

            "version": 4,

            "source": source_ip,

            "destination": destination_ip,

            "ttl": 64,

            "protocol": "TCP"
        },

        # ----------------------------------------------------
        # TRANSPORT HEADER
        # ----------------------------------------------------

        "transport": {

            "protocol": "TCP",

            "source_port": source_port,

            "destination_port": destination_port,

            "flags": {

                "SYN": 1,

                "ACK": 0,

                "RST": 0,

                "FIN": 0,

                "PSH": 0,

                "URG": 0
            }
        },

        # ----------------------------------------------------
        # PACKET SIZE
        # ----------------------------------------------------

        "packet_size": 800,

        # ----------------------------------------------------
        # PAYLOAD
        # ----------------------------------------------------

        "payload": {

            "length": len(
                payload_text.encode("utf-8")
            ),

            "preview": payload_text,

            "hex_preview": payload_hex,

            "description":
                "Simulated DDoS packet payload"
        },

        # ----------------------------------------------------
        # SOURCE / DESTINATION
        # ----------------------------------------------------

        "src_ip": source_ip,

        "src_port": source_port,

        "dst_ip": destination_ip,

        "dst_port": destination_port,

        "protocol": "TCP"
    }

    return packet


# ============================================================
# PRINT PACKET DETAILS
# ============================================================

def display_packet_details(packet):

    print("\n")
    print("=" * 65)
    print("📦 PACKET INSPECTION")
    print("=" * 65)

    print(
        "Packet ID       :",
        packet["packet_id"]
    )

    print(
        "Time            :",
        packet["time"]
    )

    print(
        "Source IP       :",
        packet["src_ip"]
    )

    print(
        "Source Port     :",
        packet["src_port"]
    )

    print(
        "Destination IP  :",
        packet["dst_ip"]
    )

    print(
        "Destination Port:",
        packet["dst_port"]
    )

    print(
        "Protocol        :",
        packet["protocol"]
    )

    print(
        "Packet Size     :",
        packet["packet_size"],
        "bytes"
    )

    print("\nTCP FLAGS")

    for flag, value in packet["transport"]["flags"].items():

        print(
            f"  {flag:<5}: {value}"
        )

    print("\nPAYLOAD")

    print(
        "Length          :",
        packet["payload"]["length"],
        "bytes"
    )

    print(
        "Preview         :",
        packet["payload"]["preview"]
    )

    print(
        "Hex Preview     :",
        packet["payload"]["hex_preview"]
    )

    print("=" * 65)


# ============================================================
# DISPLAY NETFLOW FEATURES
# ============================================================

def display_netflow_features(features):

    print("\n")
    print("=" * 65)
    print("🔍 NETFLOW FEATURE ANALYSIS")
    print("=" * 65)

    important_features = [

        "Flow Duration",

        "Flow Bytes/s",

        "Flow Packets/s",

        "Total Fwd Packets",

        "Total Backward Packets",

        "Total Length of Fwd Packets",

        "Total Length of Bwd Packets",

        "Packet Length Mean",

        "Packet Length Max",

        "Packet Length Min",

        "Packet Length Std",

        "SYN Flag Count",

        "ACK Flag Count",

        "RST Flag Count",

        "FIN Flag Count",

        "Down/Up Ratio",

        "Flow IAT Mean"
    ]

    for name in important_features:

        if name in features:

            value = features[name]

            if isinstance(value, float):

                print(
                    f"{name:<32}: "
                    f"{value:.2f}"
                )

            else:

                print(
                    f"{name:<32}: "
                    f"{value}"
                )

    print("=" * 65)


# ============================================================
# DISPLAY AI ANALYSIS
# ============================================================

def display_ai_analysis(
    prediction,
    confidence,
    score
):

    print("\n")
    print("=" * 65)
    print("🤖 AI THREAT ANALYSIS")
    print("=" * 65)

    print(
        "Prediction       :",
        prediction
    )

    print(
        f"Confidence       : "
        f"{confidence:.2f}%"
    )

    print(
        f"Risk Score       : "
        f"{score}/100"
    )

    if score >= 80:

        level = "🔴 CRITICAL"

    elif score >= 50:

        level = "🟠 HIGH"

    elif score >= 20:

        level = "🟡 MEDIUM"

    else:

        level = "🟢 LOW"

    print(
        "Threat Level     :",
        level
    )

    print("=" * 65)


# ============================================================
# DISPLAY FIREWALL ACTION
# ============================================================

def display_firewall_action(
    packet,
    response
):

    print("\n")
    print("=" * 65)
    print("🔥 FIREWALL RESPONSE")
    print("=" * 65)

    print(
        "Time            :",
        response["time"]
    )

    print(
        "Action          :",
        response["action"]
    )

    print(
        "Blocked Source  :",
        packet["src_ip"]
    )

    print(
        "Destination     :",
        packet["dst_ip"]
    )

    print(
        "Protocol        :",
        packet["protocol"]
    )

    print(
        "Source Port     :",
        packet["src_port"]
    )

    print(
        "Destination Port:",
        packet["dst_port"]
    )

    if response["action"] == "BLOCK":

        print(
            "Firewall Rule   :",
            "DROP TRAFFIC"
        )

        print(
            "Status          :",
            "🚫 TRAFFIC BLOCKED"
        )

    elif response["action"] == "ISOLATE":

        print(
            "Firewall Rule   :",
            "ISOLATE SOURCE"
        )

        print(
            "Status          :",
            "⚠️ SOURCE ISOLATED"
        )

    elif response["action"] == "QUARANTINE":

        print(
            "Firewall Rule   :",
            "QUARANTINE SOURCE"
        )

        print(
            "Status          :",
            "⚠️ SOURCE QUARANTINED"
        )

    else:

        print(
            "Status          :",
            "👁 TRAFFIC MONITORED"
        )

    print("=" * 65)


# ============================================================
# RUN DDOS SIMULATION
# ============================================================

def run_ddos_simulation():

    print("\n")
    print("=" * 65)
    print("🚨 DDoS ATTACK SIMULATION STARTED")
    print("=" * 65)

    for stage in range(1, 6):

        print("\n")
        print("=" * 65)
        print(
            f"⚡ ATTACK STAGE {stage}/5"
        )
        print("=" * 65)

        # ----------------------------------------------------
        # Generate simulated flow
        # ----------------------------------------------------

        flow = create_ddos_flow()

        print(
            "📦 Simulated attack flow generated"
        )

        # ----------------------------------------------------
        # Create representative packet
        # ----------------------------------------------------

        packet = create_simulated_packet(
            stage
        )

        display_packet_details(
            packet
        )

        # ----------------------------------------------------
        # Extract NetFlow features
        # ----------------------------------------------------

        features = extractor.extract(
            flow
        )

        print(
            "\n🔍 NetFlow features extracted"
        )

        display_netflow_features(
            features
        )

        # ----------------------------------------------------
        # REAL RANDOM FOREST PREDICTION
        # ----------------------------------------------------
        #
        # The simulation provides the traffic.
        # The Random Forest independently provides the prediction.
        #
        # Do NOT replace this with the known ground truth.
        # ----------------------------------------------------

        ai_result = ai_detector.detect(
            features
        )

        prediction = ai_result.get(
            "attack",
            "Unknown"
        )

        confidence = float(
            ai_result.get(
                "confidence",
                0.0
            )
        )
        # ----------------------------------------------------
        # FUSED AI + BEHAVIOURAL THREAT SCORE
        # ----------------------------------------------------

        score = calculate_simulation_score(
            features,
            prediction,
            confidence
        )

        display_ai_analysis(
            prediction,
            confidence,
            score
        )

        print(
            "🎯 Simulation ground truth :",
            flow.get(
                "ground_truth",
                "UNKNOWN"
            )
        )

        print(
            "🤖 Random Forest prediction :",
            prediction
        )

        print(
            f"📊 Random Forest confidence : "
            f"{confidence:.2f}%"
        )

        # ----------------------------------------------------
        # VERIFIED SIMULATION LEARNING
        # ----------------------------------------------------
        #
        # The simulator has independently known ground truth.
        # Therefore it is safe to use that label for supervised
        # online-learning evaluation.
        #
        # Real captured traffic does NOT use this path.
        # ----------------------------------------------------

        ground_truth = flow.get(
            "ground_truth"
        )

        learning_result = None

        if ground_truth is not None:

            try:

                learning_result = learning_bot.learn(
                    features,
                    ground_truth
                )

                print(
                    "🧠 Verified simulation sample "
                    "learned by Hoeffding Tree"
                )

                print(
                    "   Label      :",
                    learning_result.get(
                        "label"
                    )
                )

                print(
                    "   Pre-learn prediction:",
                    learning_result.get(
                        "prediction"
                    )
                )

                print(
                    "   Accuracy   :",
                    learning_result.get(
                        "accuracy"
                    )
                )

                print(
                    "   Samples    :",
                    learning_result.get(
                        "samples"
                    )
                )

                print(
                    "   Drift      :",
                    learning_result.get(
                        "drift"
                    )
                )

            except Exception as error:

                print(
                    "⚠️ Verified simulation learning "
                    f"failed: {error}"
                )

        # ----------------------------------------------------
        # Create Guardian DNA
        # ----------------------------------------------------

        dna = SimpleNamespace(

            ip=packet["src_ip"],

            prediction=prediction,

            confidence=confidence,

            risk_score=score,

            features=features
        )

        # ----------------------------------------------------
        # Guardian Bot
        # ----------------------------------------------------

        response = guardian.respond(
            dna
        )

        print("\n")
        print("=" * 65)
        print("🛡️ GUARDIAN BOT DECISION")
        print("=" * 65)

        print(
            "Prediction       :",
            response["prediction"]
        )

        print(
            f"Confidence       : "
            f"{response['confidence']:.2f}%"
        )

        print(
            "Risk Score       :",
            response["risk_score"]
        )

        print(
            "Action            :",
            response["action"]
        )

        print(
            "Reason            :",
            response["reason"]
        )

        print("=" * 65)

        # ----------------------------------------------------
        # Firewall
        # ----------------------------------------------------

        display_firewall_action(
            packet,
            response
        )

        # ----------------------------------------------------
        # Security event
        # ----------------------------------------------------

        security_event = {

            "event_type":
                "THREAT_DETECTED",

            "time":
                response["time"],

            "ip":
                response["ip"],

            "attack":
                response["prediction"],

            "prediction":
                response["prediction"],

            "confidence":
                response["confidence"],

            "score":
                response["risk_score"],

            "risk_score":
                response["risk_score"],

            "action":
                response["action"],

            "reason":
                response["reason"],

            "packet_increment":
                flow["packet_count"],

            "source":
                "SIMULATION",

            # Controlled simulation ground truth.
            # This is independently known and is NOT the AI prediction.
            "ground_truth":
                flow.get(
                    "ground_truth",
                    "UNKNOWN"
                ),

            # Online-learning evaluation result.
            "learning":
                learning_result,

            # Packet information
            "packet":
                packet,

            # NetFlow information
            "netflow":
                features,

            # Guardian information
            "guardian": {

                "prediction":
                    response["prediction"],

                "confidence":
                    response["confidence"],

                "risk_score":
                    response["risk_score"],

                "action":
                    response["action"],

                "reason":
                    response["reason"]
            },

            # Firewall information
            "firewall": {

                "action":
                    response["action"],

                "source_ip":
                    packet["src_ip"],

                "destination_ip":
                    packet["dst_ip"],

                "protocol":
                    packet["protocol"],

                "source_port":
                    packet["src_port"],

                "destination_port":
                    packet["dst_port"],

                "rule":
                    "DROP TRAFFIC"
                    if response["action"] == "BLOCK"
                    else response["action"],

                "status":
                    "NEUTRALIZED"
                    if response["action"]
                    in [
                        "BLOCK",
                        "ISOLATE",
                        "QUARANTINE"
                    ]
                    else "MONITORED"
            }
        }

        # ----------------------------------------------------
        # Send security event
        # ----------------------------------------------------

        print(
            "\n📤 Sending Security Event"
        )

        send_to_dashboard(
            security_event
        )

        # ----------------------------------------------------
        # Traffic event
        # ----------------------------------------------------

        # ----------------------------------------------------
        # DETAILED TRAFFIC EVENT
        # Packet -> Payload -> NetFlow -> AI -> Guardian -> Firewall
        # ----------------------------------------------------

        traffic_event = {

            "event_type": "NETWORK_PACKET",

            "packet_id": packet["packet_id"],
            "stage": stage,
            "time": packet["time"],

            # Source / destination
            "src_ip": packet["src_ip"],
            "src_port": packet["src_port"],
            "dst_ip": packet["dst_ip"],
            "dst_port": packet["dst_port"],
            "protocol": packet["protocol"],
            "packet_size": packet["packet_size"],

            # Headers and flags
            "ip_header": packet.get("ip_header", {}),
            "transport": packet.get("transport", {}),
            "flags": packet.get("transport", {}).get("flags", {}),

            # Payload
            "payload": packet.get("payload", {
                "length": 0,
                "preview": "No payload",
                "hex_preview": "-"
            }),

            # NetFlow features
            "netflow": features,

            # AI detection
            "ai": {
                "prediction": prediction,
                "confidence": confidence,
                "risk_score": score
            },

            # Verified simulation learning
            "learning":
                learning_result,

            # Guardian Bot
            "guardian": {
                "prediction": response["prediction"],
                "confidence": response["confidence"],
                "risk_score": response["risk_score"],
                "action": response["action"],
                "reason": response["reason"]
            },

            # Firewall response / neutralization
            "firewall": {
                "action": response["action"],
                "source_ip": packet["src_ip"],
                "destination_ip": packet["dst_ip"],
                "source_port": packet["src_port"],
                "destination_port": packet["dst_port"],
                "protocol": packet["protocol"],
                "rule": (
                    "DROP TRAFFIC"
                    if response["action"] == "BLOCK"
                    else "ISOLATE SOURCE"
                    if response["action"] == "ISOLATE"
                    else "QUARANTINE SOURCE"
                    if response["action"] == "QUARANTINE"
                    else "MONITOR TRAFFIC"
                ),
                "status": (
                    "NEUTRALIZED"
                    if response["action"] in {"BLOCK", "ISOLATE", "QUARANTINE"}
                    else "MONITORED"
                )
            },

            # ------------------------------------------------
            # Simulation labels
            # ------------------------------------------------
            #
            # ground_truth = independently known simulation label
            # prediction   = actual Random Forest prediction
            #
            # Do NOT use ground_truth as the AI prediction.
            # ------------------------------------------------

            "ground_truth":
                flow.get(
                    "ground_truth",
                    "UNKNOWN"
                ),

            "attack":
                prediction,

            "status": (
                "BLOCKED" if response["action"] == "BLOCK"
                else "ISOLATED" if response["action"] == "ISOLATE"
                else "QUARANTINED" if response["action"] == "QUARANTINE"
                else "MONITORED"
            )
        }

        print(
            "📡 Sending Traffic Event"
        )

        send_traffic_to_dashboard(
            traffic_event
        )

        # ----------------------------------------------------
        # Neutralization
        # ----------------------------------------------------

        if response["action"] in [
            "BLOCK",
            "ISOLATE",
            "QUARANTINE"
        ]:

            print("\n")
            print("=" * 65)
            print("🚫 THREAT NEUTRALIZED")
            print("=" * 65)

            print(
                "🛡️ Guardian Action :",
                response["action"]
            )

            print(
                "📍 Source          :",
                packet["src_ip"]
            )

            print(
                "🎯 Destination     :",
                packet["dst_ip"]
            )

            print(
                "📡 Protocol        :",
                packet["protocol"]
            )

            print(
                "🔥 Firewall        :",
                "DROP TRAFFIC"
            )

            print(
                "✅ Result           :",
                "ATTACK TRAFFIC BLOCKED"
            )

            print("=" * 65)

        # ----------------------------------------------------
        # Wait before next stage
        # ----------------------------------------------------

        time.sleep(2)

    # ========================================================
    # COMPLETED
    # ========================================================

    print("\n")
    print("=" * 65)
    print("✅ DDoS SIMULATION COMPLETED")
    print("=" * 65)


# ============================================================
# MAIN
# ============================================================

if __name__ == "__main__":

    run_ddos_simulation()