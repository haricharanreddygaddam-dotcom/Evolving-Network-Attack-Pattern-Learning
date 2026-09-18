# ============================================================
# AI NETWORK DEFENCE - BEHAVIOURAL ATTACK CLASSIFIER
# ============================================================

from detection import flow_manager
from rules.sql_detector import detect_sql
from rules.ddos_detector import detect_ddos
from rules.portscan_detector import detect_port_scan
from rules.bruteforce_detector import detect_bruteforce
from rules.malware_detector import detect_malware
from rules.dns_detector import detect_dns_tunnel


# ============================================================
# SAFE HELPERS
# ============================================================

def _number(features, *keys, default=0.0):
    if not isinstance(features, dict):
        return default
    for key in keys:
        value = features.get(key)
        if value is None:
            continue
        try:
            return float(value)
        except (TypeError, ValueError):
            continue
    return default


def _integer(features, *keys, default=0):
    value = _number(features, *keys, default=default)
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _bool(features, *keys):
    if not isinstance(features, dict):
        return False
    for key in keys:
        value = features.get(key)
        if value is None:
            continue
        if isinstance(value, str):
            return value.strip().lower() in ("true", "1", "yes", "on")
        return bool(value)
    return False


# ============================================================
# SOURCE-LEVEL SCAN EVIDENCE
# ============================================================

def _get_source_scan_evidence(info):
    default = {"unique_ports": 0, "attempts": 0, "syn_count": 0}

    if not isinstance(info, dict):
        return default

    src_ip = info.get("src_ip")
    if not src_ip:
        return default

    try:
        activity = flow_manager.source_activity.get(src_ip)
    except Exception as error:
        print(f"⚠️ Source scan state error: {error}")
        return default

    if not isinstance(activity, dict):
        return default

    ports = activity.get("ports", set())
    unique_ports = len(ports) if isinstance(ports, (set, list, tuple)) else 0

    try:
        attempts = int(activity.get("attempts", 0))
    except (TypeError, ValueError):
        attempts = 0

    try:
        syn_count = int(activity.get("syn_count", 0))
    except (TypeError, ValueError):
        syn_count = 0

    return {
        "unique_ports": unique_ports,
        "attempts": attempts,
        "syn_count": syn_count,
    }


# ============================================================
# PAYLOAD EXTRACTION
# ============================================================

def _extract_payload(info):
    if not isinstance(info, dict):
        return ""

    candidates = (
        info.get("payload"),
        info.get("raw_payload"),
        info.get("packet_payload"),
        info.get("data"),
        info.get("http_payload"),
        info.get("payload_preview"),
    )

    for value in candidates:
        if value is None:
            continue
        if isinstance(value, bytes):
            try:
                return value.decode("utf-8", errors="ignore")
            except Exception:
                continue
        if isinstance(value, str) and value.strip():
            return value

    return ""


def _sql_evidence(info):
    payload = _extract_payload(info)
    if not payload:
        return False
    try:
        return bool(detect_sql(payload))
    except Exception as error:
        print(f"⚠️ SQL detector error: {error}")
        return False


# ============================================================
# PACKET + FLOW FEATURES
# ============================================================

def _build_detector_features(info, features):
    detector_features = {}

    if isinstance(features, dict):
        detector_features.update(features)

    if isinstance(info, dict):
        for field in (
            "src_ip", "dst_ip", "src_port", "dst_port",
            "protocol", "transport", "packet_size", "flags",
            "timestamp", "payload"
        ):
            if field in info and info[field] is not None:
                detector_features[field] = info[field]

    return detector_features


# ============================================================
# DDOS SIGNAL
# ============================================================

def _ddos_signal(features):
    pps = _number(features, "packets_per_second", "Flow Packets/s")
    bps = _number(features, "bytes_per_second", "Flow Bytes/s")
    packet_count = _integer(features, "packet_count", "Total Packets")
    packet_token_usage = _number(features, "Packet Token Usage")
    byte_token_usage = _number(features, "Byte Token Usage")
    packet_token_exceeded = _bool(features, "packet_token_exceeded", "Packet Token Exceeded")
    byte_token_exceeded = _bool(features, "byte_token_exceeded", "Byte Token Exceeded")
    syn_count = _integer(features, "SYN Flag Count", "scan_syn_count")
    syn_rate = _number(features, "SYN Rate")

    score = 0

    if pps >= 1000:
        score += 3
    elif pps >= 500:
        score += 3
    elif pps >= 250:
        score += 2
    elif pps >= 150:
        score += 2
    elif pps >= 100:
        score += 1

    if packet_count >= 2000:
        score += 3
    elif packet_count >= 1000:
        score += 3
    elif packet_count >= 500:
        score += 2
    elif packet_count >= 250:
        score += 1

    if bps >= 10_000_000:
        score += 3
    elif bps >= 5_000_000:
        score += 2
    elif bps >= 1_000_000:
        score += 2
    elif bps >= 250_000:
        score += 1

    if packet_token_usage >= 0.90:
        score += 2
    elif packet_token_usage >= 0.75:
        score += 1

    if byte_token_usage >= 0.90:
        score += 2
    elif byte_token_usage >= 0.75:
        score += 1

    if packet_token_exceeded:
        score += 2
    if byte_token_exceeded:
        score += 2

    if syn_count >= 100:
        score += 3
    elif syn_count >= 50:
        score += 2
    elif syn_count >= 25:
        score += 1

    if syn_rate >= 50:
        score += 2
    elif syn_rate >= 25:
        score += 1

    return score


# ============================================================
# PORT SCAN SIGNAL
# ============================================================

def _portscan_signal(features):
    unique_ports = _integer(features, "Unique Destination Ports", "scan_unique_ports")
    attempts = _integer(features, "Scan Attempts", "scan_attempts")
    syn_count = _integer(features, "Scan SYN Count", "scan_syn_count", "SYN Flag Count")

    score = 0

    if unique_ports >= 100:
        score += 5
    elif unique_ports >= 50:
        score += 4
    elif unique_ports >= 25:
        score += 3
    elif unique_ports >= 15:
        score += 2
    elif unique_ports >= 10:
        score += 2
    elif unique_ports >= 5:
        score += 1

    if attempts >= 100:
        score += 3
    elif attempts >= 50:
        score += 2
    elif attempts >= 20:
        score += 2
    elif attempts >= 10:
        score += 1

    if syn_count >= 50:
        score += 3
    elif syn_count >= 20:
        score += 2
    elif syn_count >= 10:
        score += 1
    elif syn_count >= 5:
        score += 1

    return score


# ============================================================
# BRUTE FORCE SIGNAL
# ============================================================

def _bruteforce_signal(features):
    packet_count = _integer(features, "packet_count", "Total Packets")
    duration = _number(features, "duration", "Flow Duration", default=0)
    pps = _number(features, "packets_per_second", "Flow Packets/s")
    fwd = _integer(features, "Total Fwd Packets", "fwd_packet_count")
    bwd = _integer(features, "Total Backward Packets", "bwd_packet_count")
    syn_count = _integer(features, "SYN Flag Count", "scan_syn_count")
    ack_count = _integer(features, "ACK Flag Count")
    unique_ports = _integer(features, "Unique Destination Ports", "scan_unique_ports")
    dst_port = _integer(features, "dst_port", "Destination Port")

    if packet_count < 15:
        return 0
    if pps >= 50:
        return 0
    if unique_ports >= 5:
        return 0

    score = 0

    if 0 < duration <= 60:
        score += 1
    if 0 < duration <= 30:
        score += 1
    if fwd >= 5 and bwd >= 3:
        score += 2
    if ack_count >= 3:
        score += 1
    if ack_count >= 10:
        score += 1
    if syn_count >= 3:
        score += 1
    if syn_count >= 5:
        score += 1

    if dst_port in {21, 22, 23, 25, 110, 143, 445, 3389, 5900, 5985, 5986}:
        score += 2

    return score


# ============================================================
# MAIN CLASSIFIER
# ============================================================

def classify_attack(info, features):
    if not isinstance(features, dict):
        features = {}
    if not isinstance(info, dict):
        info = {}

    detector_features = _build_detector_features(info, features)

    # --------------------------------------------------------
    # SOURCE-WIDE SCAN STATE
    # --------------------------------------------------------
    source_scan = _get_source_scan_evidence(info)
    source_unique_ports = source_scan["unique_ports"]
    source_scan_attempts = source_scan["attempts"]
    source_syn_count = source_scan["syn_count"]

    # Make source-wide values authoritative for scan detection.
    portscan_features = dict(detector_features)
    portscan_features["scan_unique_ports"] = source_unique_ports
    portscan_features["scan_attempts"] = source_scan_attempts
    portscan_features["scan_syn_count"] = source_syn_count
    portscan_features["Unique Destination Ports"] = source_unique_ports
    portscan_features["Scan Attempts"] = source_scan_attempts
    portscan_features["SYN Flag Count"] = source_syn_count

    # ========================================================
    # 1. MALWARE
    # ========================================================
    try:
        if detect_malware(info):
            print("🦠 ATTACK CLASSIFIER: Malware")
            return "Malware"
    except Exception as error:
        print(f"⚠️ Malware detector error: {error}")

    # ========================================================
    # 2. SQL INJECTION
    # ========================================================
    if _sql_evidence(info):
        print("💉 ATTACK CLASSIFIER: SQL Injection")
        return "SQL Injection"

    # ========================================================
    # 3. DNS TUNNEL
    # ========================================================
    try:
        if detect_dns_tunnel(info):
            print("🌐 ATTACK CLASSIFIER: DNS Tunnel")
            return "DNS Tunnel"
    except Exception as error:
        print(f"⚠️ DNS detector error: {error}")

    # ========================================================
    # 4. DDOS
    # ========================================================
    ddos_score = _ddos_signal(detector_features)
    ddos_features = dict(detector_features)
    ddos_features.setdefault("packets_per_second", _number(detector_features, "Flow Packets/s"))
    ddos_features.setdefault("bytes_per_second", _number(detector_features, "Flow Bytes/s"))
    ddos_features.setdefault("packet_count", _integer(detector_features, "Total Packets"))

    try:
        ddos_rule = detect_ddos(ddos_features)
    except Exception as error:
        print(f"⚠️ DDoS detector error: {error}")
        ddos_rule = False

    # --------------------------------------------------------
    # EXPLICIT DDOS DETECTOR
    #
    # The rule detector is authoritative for the minimum
    # DDoS thresholds:
    #
    #   PPS > 150
    #   OR packet_count > 500
    #
    # Behavioural score is retained as supporting evidence.
    # --------------------------------------------------------

    if ddos_rule:
        print(
            f"🚨 ATTACK CLASSIFIER: DDoS "
            f"(rule=True, score={ddos_score})"
        )
        return "DDoS"

    # Strong behavioural evidence can also identify DDoS
    # even when the explicit rule does not fire.
    if ddos_score >= 7:
        print(
            f"🚨 ATTACK CLASSIFIER: DDoS "
            f"(behavioural score={ddos_score})"
        )
        return "DDoS"

    # ========================================================
    # ========================================================
    # 5. PORT SCAN
    # ========================================================

    # ========================================================
    # SOURCE-LEVEL PORT SCAN EVIDENCE
    #
    # A port scan is SOURCE-WIDE behaviour. It must not be
    # inferred from one SYN packet or one destination port.
    #
    # Minimum evidence:
    #   8 unique destination ports
    #   8 scan attempts
    #   5 SYN attempts
    # ========================================================

    portscan_features = dict(
        detector_features
    )

    portscan_features[
        "scan_unique_ports"
    ] = source_unique_ports

    portscan_features[
        "scan_attempts"
    ] = source_scan_attempts

    portscan_features[
        "scan_syn_count"
    ] = source_syn_count

    portscan_features[
        "Unique Destination Ports"
    ] = source_unique_ports

    portscan_features[
        "Scan Attempts"
    ] = source_scan_attempts

    portscan_features[
        "SYN Flag Count"
    ] = source_syn_count

    # --------------------------------------------------------
    # HARD PORT-SCAN GATE
    #
    # This prevents:
    #
    #   1 SYN  -> Port Scan
    #   1 port -> Port Scan
    #   1 attempt -> Port Scan
    #
    # The complete source behaviour must first satisfy all
    # three conditions.
    # --------------------------------------------------------

    strong_scan_pattern = (
        source_unique_ports >= 8
        and source_scan_attempts >= 8
        and source_syn_count >= 5
    )

    portscan_score = _portscan_signal(
        portscan_features
    )

    try:

        portscan_rule = detect_port_scan(
            portscan_features
        )

    except Exception as error:

        print(
            f"⚠️ Port scan detector error: {error}"
        )

        portscan_rule = False

    # --------------------------------------------------------
    # Explicit port-scan detector
    # --------------------------------------------------------

    if (
        strong_scan_pattern
        and portscan_rule
    ):

        print(
            "🔎 ATTACK CLASSIFIER: Port Scan"
        )

        return "Port Scan"

    # --------------------------------------------------------
    # Behavioural port-scan evidence
    #
    # Still requires the hard source-wide gate.
    # --------------------------------------------------------

    if (
        strong_scan_pattern
        and portscan_score >= 5
    ):

        print(
            "🔎 ATTACK CLASSIFIER: Port Scan"
        )

        return "Port Scan"

    # 6. BRUTE FORCE
    # ========================================================
    bruteforce_score = _bruteforce_signal(detector_features)

    try:
        bruteforce_rule = detect_bruteforce(detector_features)
    except Exception as error:
        print(f"⚠️ Brute-force detector error: {error}")
        bruteforce_rule = False

    if bruteforce_rule and bruteforce_score >= 3:
        print("🔐 ATTACK CLASSIFIER: Brute Force")
        return "Brute Force"

    # ========================================================
    # NORMAL
    # ========================================================
    print("✅ ATTACK CLASSIFIER: Normal")
    return "Normal"
