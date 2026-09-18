# ============================================================
# AI NETWORK DEFENCE
# PACKET CAPTURE + HYBRID ATTACK DECISION ENGINE
# ============================================================

import json
from types import SimpleNamespace

from scapy.all import sniff, Raw

from capture.packet_parser import parse_packet

# IMPORTANT:
# Import the module itself so we can access the authoritative
# source-wide scan state.
from detection import flow_manager
from detection.flow_manager import update_flow

from detection.netflow_feature_extractor import (
    NetFlowFeatureExtractor
)

from detection.ai_detector import AIDetector

from bots.learning_bot import LearningBot
from bots.guardian.guardian_bot import GuardianBot

from utils.threat_score import calculate_score

from rules.attack_classifier import classify_attack
from rules.sql_detector import detect_sql

from utils.logger import write_log

from incidents.incident_manager import create_incident
from correlation.attack_correlator import attack_correlator

from services.socket_service import (
    emit_security_event,
    emit_traffic_event
)


# ============================================================
# INITIALIZE COMPONENTS
# ============================================================

bot = LearningBot()

netflow_extractor = NetFlowFeatureExtractor()

ai_detector = AIDetector()

guardian = GuardianBot()


# ============================================================
# CONSTANTS
# ============================================================

BENIGN_LABELS = {
    "",
    "BENIGN",
    "NORMAL",
    "NONE",
    "NO THREAT",
    "SAFE"
}


NEUTRALIZED_ACTIONS = {
    "BLOCK",
    "ISOLATE",
    "QUARANTINE"
}


# ============================================================
# SAFE VALUE HELPERS
# ============================================================

def get_value(
    data,
    *keys,
    default=None
):

    if not isinstance(
        data,
        dict
    ):

        return default


    for key in keys:

        if (
            key in data
            and data[key] is not None
        ):

            return data[key]


    return default


# ============================================================
# SAFE NUMBER
# ============================================================

def safe_float(
    value,
    default=0.0
):

    try:

        return float(value)

    except (
        TypeError,
        ValueError
    ):

        return default


# ============================================================
# SAFE INTEGER
# ============================================================

def safe_int(
    value,
    default=0
):

    try:

        return int(value)

    except (
        TypeError,
        ValueError
    ):

        return default


# ============================================================
# CONFIDENCE NORMALIZATION
# ============================================================

def normalize_confidence(value):

    if value is None:

        return 0


    try:

        if isinstance(
            value,
            str
        ):

            value = value.strip()

            if value.endswith("%"):

                value = value[:-1]


        value = float(value)


    except (
        TypeError,
        ValueError
    ):

        return 0


    # --------------------------------------------------------
    # AI models sometimes return 0.78 instead of 78
    # --------------------------------------------------------

    if 0 <= value <= 1:

        value *= 100


    return round(
        max(
            0,
            min(
                100,
                value
            )
        ),
        2
    )


# ============================================================
# BENIGN CHECK
# ============================================================

def is_benign(
    attack
):

    return (
        str(
            attack or ""
        )
        .strip()
        .upper()
        in BENIGN_LABELS
    )


# ============================================================
# ATTACK NORMALIZATION
# ============================================================

def normalize_attack(
    attack
):

    value = str(
        attack or "BENIGN"
    ).strip().upper()


    if value in BENIGN_LABELS:

        return "BENIGN"


    aliases = {

        "DDOS":
            "DDOS",

        "DOS":
            "DOS",

        "PORT_SCAN":
            "PORT SCAN",

        "PORTSCAN":
            "PORT SCAN",

        "BRUTE_FORCE":
            "BRUTE FORCE",

        "BRUTEFORCE":
            "BRUTE FORCE",

        "SQL_INJECTION":
            "SQL INJECTION",

        "SQLI":
            "SQL INJECTION",

        "COMMAND_INJECTION":
            "COMMAND INJECTION"

    }


    return aliases.get(
        value,
        value
    )


# ============================================================
# PAYLOAD EXTRACTION
# ============================================================

def extract_payload(
    packet
):

    if packet is None:

        return ""


    try:

        if packet.haslayer(Raw):

            raw_data = bytes(
                packet[Raw].load
            )


            return raw_data.decode(
                "utf-8",
                errors="ignore"
            )


    except Exception as error:

        print(
            f"⚠️ Payload extraction failed: {error}"
        )


    return ""


# ============================================================
# PAYLOAD INFORMATION
# ============================================================

def build_payload_info(
    packet,
    payload
):

    if not payload:

        return {

            "length": 0,

            "preview": "No payload",

            "hex_preview": "-"

        }


    try:

        raw = payload.encode(
            "utf-8",
            errors="ignore"
        )

        hex_preview = raw.hex()

    except Exception:

        hex_preview = "-"


    preview = str(
        payload
    )


    if len(preview) > 500:

        preview = (
            preview[:500]
            + "..."
        )


    if len(hex_preview) > 500:

        hex_preview = (
            hex_preview[:500]
            + "..."
        )


    return {

        "length": len(
            payload.encode(
                "utf-8",
                errors="ignore"
            )
        ),

        "preview": preview,

        "hex_preview": hex_preview

    }


# ============================================================
# PACKET PROCESSING
# ============================================================

def process_packet(
    packet
):

    print(
        "\n📦 Packet received"
    )


    try:

        # ====================================================
        # PARSE PACKET
        # ====================================================

        info = parse_packet(
            packet
        )


        if not info:

            return


        if not isinstance(
            info,
            dict
        ):

            return


        # ====================================================
        # EXTRACT PAYLOAD
        # ====================================================

        payload = extract_payload(
            packet
        )


        payload_info = build_payload_info(
            packet,
            payload
        )


        # ----------------------------------------------------
        # Make payload available to attack_classifier
        # ----------------------------------------------------

        if payload:

            info["payload"] = payload

            info["raw_payload"] = payload

            info["payload_preview"] = payload


        info["payload_info"] = (
            payload_info
        )


        # ====================================================
        # BASIC PACKET INFORMATION
        # ====================================================

        src_ip = get_value(
            info,
            "src_ip",
            "source_ip",
            default="-"
        )


        dst_ip = get_value(
            info,
            "dst_ip",
            "destination_ip",
            default="-"
        )


        protocol = get_value(
            info,
            "transport",
            "protocol",
            default="-"
        )


        src_port = get_value(
            info,
            "src_port",
            "source_port",
            default=0
        )


        dst_port = get_value(
            info,
            "dst_port",
            "destination_port",
            default=0
        )


        packet_size = get_value(
            info,
            "packet_size",
            "size",
            default=0
        )


        timestamp = get_value(
            info,
            "timestamp",
            "time",
            default=""
        )


        # ====================================================
        # SAFE BASIC VALUES
        # ====================================================

        src_port = safe_int(
            src_port
        )

        dst_port = safe_int(
            dst_port
        )

        packet_size = safe_int(
            packet_size
        )


        # ====================================================
        # UPDATE FLOW
        # ====================================================

        key, flow = update_flow(
            info
        )


        if not isinstance(
            flow,
            dict
        ):

            flow = {}


        # ====================================================
        # EXTRACT NETFLOW FEATURES
        # ====================================================

        try:

            features = netflow_extractor.extract(
                flow
            )

        except Exception as error:

            print(
                f"⚠️ NetFlow extraction failed: {error}"
            )

            features = {}


        if not isinstance(
            features,
            dict
        ):

            features = {}


        # ====================================================
        # FLOW BASIC VALUES
        # ====================================================

        packet_count = safe_int(
            flow.get(
                "packet_count",
                0
            )
        )


        total_bytes = safe_float(
            flow.get(
                "total_bytes",
                0
            )
        )


        # ====================================================
        # DURATION
        # ====================================================

        duration = features.get(
            "duration",
            None
        )


        if duration is None:

            try:

                duration = (
                    flow["last_seen"]
                    -
                    flow["start_time"]
                ).total_seconds()

            except (
                KeyError,
                TypeError,
                AttributeError
            ):

                duration = 1


        duration = safe_float(
            duration,
            1
        )


        if duration <= 0:

            duration = 1


        # ====================================================
        # AVERAGE PACKET SIZE
        # ====================================================

        avg_packet_size = get_value(
            features,
            "Average Packet Size",
            "avg_packet_size",
            default=0
        )


        avg_packet_size = safe_float(
            avg_packet_size
        )


        if avg_packet_size <= 0:

            packet_sizes = flow.get(
                "packet_sizes",
                []
            )


            if (
                isinstance(
                    packet_sizes,
                    list
                )
                and packet_sizes
            ):

                try:

                    avg_packet_size = (
                        sum(packet_sizes)
                        /
                        len(packet_sizes)
                    )

                except Exception:

                    avg_packet_size = 0


        # ====================================================
        # PACKETS PER SECOND
        # ====================================================

        packets_per_second = get_value(
            features,
            "Flow Packets/s",
            "packets_per_second",
            "pps",
            default=0
        )


        packets_per_second = safe_float(
            packets_per_second
        )


        if packets_per_second <= 0:

            packets_per_second = (
                packet_count
                /
                duration
            )


        # ====================================================
        # BYTES PER SECOND
        # ====================================================

        bytes_per_second = get_value(
            features,
            "Flow Bytes/s",
            "bytes_per_second",
            "bps",
            default=0
        )


        bytes_per_second = safe_float(
            bytes_per_second
        )


        if bytes_per_second <= 0:

            bytes_per_second = (
                total_bytes
                /
                duration
            )


        # ====================================================
        # COMPATIBILITY FEATURES
        # ====================================================

        features["duration"] = (
            duration
        )


        features["packet_count"] = (
            packet_count
        )


        features["total_bytes"] = (
            total_bytes
        )


        features["avg_packet_size"] = (
            avg_packet_size
        )


        features["packets_per_second"] = (
            packets_per_second
        )


        features["bytes_per_second"] = (
            bytes_per_second
        )


        # ====================================================
        # FLOW-LOCAL SCAN VALUES
        # ====================================================
        #
        # Keep these available for compatibility with the
        # existing feature extractor.
        #
        # IMPORTANT:
        # These are NOT used for final source-wide scan
        # evidence below.
        # ====================================================

        features["scan_unique_ports"] = safe_int(
            flow.get(
                "scan_unique_ports",
                0
            )
        )


        features["scan_attempts"] = safe_int(
            flow.get(
                "scan_attempts",
                0
            )
        )


        features["scan_syn_count"] = safe_int(
            flow.get(
                "scan_syn_count",
                0
            )
        )


        # ====================================================
        # TOKEN FLAGS
        # ====================================================

        if (
            "packet_token_exceeded"
            not in features
        ):

            features["packet_token_exceeded"] = bool(
                features.get(
                    "Packet Token Exceeded",
                    False
                )
            )


        if (
            "byte_token_exceeded"
            not in features
        ):

            features["byte_token_exceeded"] = bool(
                features.get(
                    "Byte Token Exceeded",
                    False
                )
            )


        # ====================================================
        # PAYLOAD FEATURES
        # ====================================================

        features["payload_length"] = (
            payload_info["length"]
        )


        features["payload"] = (
            payload
        )


        # ====================================================
        # ML PREDICTION
        # ====================================================

        try:

            result = bot.analyze(
                features
            )

        except Exception as error:

            print(
                f"⚠️ ML analysis failed: {error}"
            )

            result = {}


        if not isinstance(
            result,
            dict
        ):

            result = {}


        # ====================================================
        # AI DETECTION
        # ====================================================

        try:

            ai_result = ai_detector.detect(
                features
            )

        except Exception as error:

            print(
                f"⚠️ AI detector failed: {error}"
            )

            ai_result = {}


        if not isinstance(
            ai_result,
            dict
        ):

            ai_result = {}


        # ====================================================
        # AI ATTACK
        # ====================================================

        ai_attack = normalize_attack(
            ai_result.get(
                "attack",
                ai_result.get(
                    "prediction",
                    "BENIGN"
                )
            )
        )


        # ====================================================
        # AI BENIGN CHECK
        # ====================================================

        benign_ai = (
            ai_attack in (
                "BENIGN",
                "NORMAL",
                "NONE",
                "NO THREAT",
                "SAFE",
                ""
            )
        )


        # ====================================================
        # AI CONFIDENCE
        # ====================================================

        confidence = ai_result.get(
            "confidence",
            0
        )


        confidence_percent = normalize_confidence(
            confidence
        )


        # ====================================================
        # RULE CLASSIFIER
        # ====================================================

        try:

            rule_attack = classify_attack(
                info,
                features
            )

        except Exception as error:

            print(
                f"⚠️ Attack classifier failed: {error}"
            )

            rule_attack = "Normal"


        rule_attack = normalize_attack(
            rule_attack
        )


        # ====================================================
        # SOURCE-WIDE SCAN BEHAVIOUR
        # ====================================================
        #
        # Port scans are source-level behaviour.
        #
        # Each destination port can create a separate flow.
        # Therefore flow-local scan_* values are NOT suitable
        # for final evidence/risk telemetry.
        #
        # flow_manager.source_activity is the authoritative
        # source-wide state.
        #
        # Example:
        #
        # 10.10.20.52
        #     ├── 8000
        #     ├── 8001
        #     ├── 8002
        #     ├── ...
        #     └── 8020
        #
        # ====================================================

        source_scan_unique_ports = 0

        source_scan_attempts = 0

        source_scan_syn_count = 0


        try:

            source_ip_for_scan = (
                info.get(
                    "src_ip"
                )
                or
                info.get(
                    "source_ip"
                )
            )


            source_activity_state = (
                flow_manager.source_activity.get(
                    source_ip_for_scan,
                    {}
                )
            )


            source_ports = (
                source_activity_state.get(
                    "ports",
                    set()
                )
            )


            if isinstance(
                source_ports,
                (set, list, tuple)
            ):

                source_scan_unique_ports = (
                    len(source_ports)
                )

            else:

                source_scan_unique_ports = 0


            source_scan_unique_ports = safe_int(
                source_scan_unique_ports
            )


            source_scan_attempts = safe_int(
                source_activity_state.get(
                    "attempts",
                    0
                )
            )


            source_scan_syn_count = safe_int(
                source_activity_state.get(
                    "syn_count",
                    0
                )
            )


        except Exception as error:

            print(
                f"⚠️ Source scan evidence error: {error}"
            )

            source_scan_unique_ports = 0

            source_scan_attempts = 0

            source_scan_syn_count = 0


        # ----------------------------------------------------
        # AUTHORITATIVE SOURCE-WIDE VALUES
        # ----------------------------------------------------

        unique_ports_value = (
            source_scan_unique_ports
        )


        scan_attempts_value = (
            source_scan_attempts
        )


        syn_count_value = (
            source_scan_syn_count
        )


        # ====================================================
        # COMPATIBILITY ALIASES
        # ====================================================

        packet_count_value = (
            packet_count
        )


        packets_per_second_value = (
            packets_per_second
        )


        # ====================================================
        # BEHAVIOURAL EVIDENCE
        # ====================================================

        # ----------------------------------------------------
        # DDoS / DoS evidence
        # ----------------------------------------------------

        ddos_evidence = (
            packets_per_second_value >= 150
            or
            packet_count_value >= 500
        )


        # ----------------------------------------------------
        # Strong Port Scan evidence
        #
        # Require:
        #   8+ unique destination ports
        #   8+ scan attempts
        #   5+ SYN packets
        #
        # This matches the Port Scan detector threshold.
        # ----------------------------------------------------

        scan_evidence = (
            unique_ports_value >= 8
            and
            scan_attempts_value >= 8
            and
            syn_count_value >= 5
        )


        # ----------------------------------------------------
        # Brute Force evidence
        # ----------------------------------------------------

        brute_evidence = (
            packet_count_value >= 25
            and
            (
                scan_attempts_value >= 10
                or
                syn_count_value >= 3
            )
        )


        # ====================================================
        # SQL PAYLOAD EVIDENCE
        # ====================================================
        #
        # Use the centralized conservative SQL detector.
        #
        # Binary/encrypted traffic must not be classified as
        # SQL merely because it contains comment-like bytes.
        # ====================================================

        try:

            sql_payload_evidence = bool(
                detect_sql(
                    payload
                )
            )

        except Exception as error:

            print(
                f"⚠️ SQL evidence detector error: {error}"
            )

            sql_payload_evidence = False


        # ====================================================
        # FINAL ATTACK DECISION
        # ====================================================
        #
        # Priority:
        #
        # 1. Strong rule classifier
        # 2. Strong behavioural evidence
        # 3. High-confidence AI + matching evidence
        # 4. High-confidence AI-only detection
        # 5. BENIGN
        #
        # Behavioral evidence is evaluated BEFORE benign_ai.
        # ====================================================


        # ----------------------------------------------------
        # 1. STRONG RULE RESULT
        # ----------------------------------------------------

        if rule_attack.upper() != "NORMAL":

            attack = rule_attack.upper()


        # ----------------------------------------------------
        # 2. STRONG PORT SCAN EVIDENCE
        # ----------------------------------------------------

        elif scan_evidence:

            attack = "PORT SCAN"


        # ----------------------------------------------------
        # 3. STRONG DDOS/DOS EVIDENCE
        # ----------------------------------------------------

        elif (
            ddos_evidence
            and
            (
                packets_per_second_value >= 150
                or
                packet_count_value >= 500
            )
        ):

            attack = "DDOS"


        # ----------------------------------------------------
        # 4. STRONG BRUTE FORCE EVIDENCE
        # ----------------------------------------------------

        elif (
            brute_evidence
            and
            packet_count_value >= 25
            and
            (
                scan_attempts_value >= 10
                or
                syn_count_value >= 3
            )
        ):

            attack = "BRUTE FORCE"


        # ----------------------------------------------------
        # 5. SQL INJECTION
        # ----------------------------------------------------
        #
        # SQL injection requires actual payload evidence.
        # AI prediction alone is not enough.
        # ----------------------------------------------------

        elif (
            ai_attack in (
                "SQL INJECTION",
                "SQL_INJECTION",
                "SQLI"
            )
            and
            sql_payload_evidence
        ):

            attack = "SQL INJECTION"


        # ----------------------------------------------------
        # 6. AI DDoS
        # ----------------------------------------------------

        elif (
            ai_attack in (
                "DDOS",
                "DOS"
            )
            and
            confidence_percent >= 90
            and
            ddos_evidence
        ):

            attack = "DDOS"


        # ----------------------------------------------------
        # 7. AI PORT SCAN
        # ----------------------------------------------------

        elif (
            ai_attack in (
                "PORT SCAN",
                "PORT_SCAN",
                "PORTSCAN"
            )
            and
            confidence_percent >= 90
            and
            scan_evidence
        ):

            attack = "PORT SCAN"


        # ----------------------------------------------------
        # 8. AI BRUTE FORCE
        # ----------------------------------------------------

        elif (
            ai_attack in (
                "BRUTE FORCE",
                "BRUTE_FORCE",
                "BRUTEFORCE"
            )
            and
            confidence_percent >= 90
            and
            brute_evidence
        ):

            attack = "BRUTE FORCE"


        # ----------------------------------------------------
        # 9. OTHER HIGH-CONFIDENCE AI ATTACK
        # ----------------------------------------------------

        elif confidence_percent >= 95:

            attack = ai_attack


        # ----------------------------------------------------
        # 10. DEFAULT
        # ----------------------------------------------------

        else:

            attack = "BENIGN"


        # ====================================================
        # FINAL DECISION DEBUG
        # ====================================================

        print(
            "\n"
            + "=" * 70
        )


        print(
            "🔎 FINAL ATTACK DECISION"
        )


        print(
            "=" * 70
        )


        print(
            "AI Prediction       :",
            ai_attack
        )


        print(
            "AI Confidence       :",
            f"{confidence_percent}%"
        )


        print(
            "Rule Prediction     :",
            rule_attack
        )


        print(
            "SQL Payload Evidence:",
            sql_payload_evidence
        )


        print(
            "DDoS Evidence       :",
            ddos_evidence
        )


        print(
            "Port Scan Evidence  :",
            scan_evidence
        )


        print(
            "Brute Force Evidence:",
            brute_evidence
        )


        print(
            "FINAL ATTACK        :",
            attack
        )


        print(
            "=" * 70
        )


                # ====================================================
        # SYNC SOURCE-WIDE SCAN EVIDENCE INTO RISK FEATURES
        # ====================================================

        features["scan_unique_ports"] = (
            unique_ports_value
        )

        features["scan_attempts"] = (
            scan_attempts_value
        )

        features["scan_syn_count"] = (
            syn_count_value
        )

        features["source_scan_unique_ports"] = (
            unique_ports_value
        )

        features["source_scan_attempts"] = (
            scan_attempts_value
        )

        features["source_scan_syn_count"] = (
            syn_count_value
        )

        # Compatibility keys used by the risk engine
        features["Unique Destination Ports"] = (
            unique_ports_value
        )

        features["Scan Attempts"] = (
            scan_attempts_value
        )

        features["SYN Flag Count"] = (
            syn_count_value
        )


        # ====================================================
        # THREAT SCORE
        # ====================================================

        try:

            score = calculate_score(
                features,
                attack=attack,
                confidence=confidence_percent
            )

        except Exception as error:

            print(
                f"⚠️ Threat score calculation failed: {error}"
            )

            score = 0
        score = round(
            max(
                0,
                min(
                    100,
                    score
                )
            ),
            2
        )


        # ====================================================
        # THREAT LEVEL
        # ====================================================

        if score >= 80:

            level = "CRITICAL"

        elif score >= 50:

            level = "HIGH"

        elif score >= 20:

            level = "MEDIUM"

        else:

            level = "LOW"


        # ====================================================
        # RISK ENGINE DEBUG
        # ====================================================

        print(
            "\n"
            + "=" * 70
        )


        print(
            "📊 RISK ENGINE INPUT"
        )


        print(
            "=" * 70
        )


        print(
            "Attack              :",
            attack
        )


        print(
            "AI Confidence       :",
            confidence_percent
        )


        print(
            "Packet Count        :",
            packet_count
        )


        print(
            "Packets/sec         :",
            round(
                packets_per_second,
                2
            )
        )


        print(
            "Bytes/sec           :",
            round(
                bytes_per_second,
                2
            )
        )


        print(
            "Total Bytes         :",
            total_bytes
        )


        print(
            "Average Packet Size :",
            round(
                avg_packet_size,
                2
            )
        )


        print(
            "Unique Ports        :",
            unique_ports_value
        )


        print(
            "Scan Attempts       :",
            scan_attempts_value
        )


        print(
            "SYN Count           :",
            syn_count_value
        )


        print(
            "Packet Token Exceed :",
            features.get(
                "packet_token_exceeded",
                False
            )
        )


        print(
            "Byte Token Exceed   :",
            features.get(
                "byte_token_exceeded",
                False
            )
        )


        print(
            "=" * 70
        )


        print(
            "\n🎯 FINAL RISK SCORE:",
            f"{score}/100"
        )


        print(
            "🚦 THREAT LEVEL:",
            level
        )


        # ====================================================
        # GUARDIAN DNA
        # ====================================================

        dna = SimpleNamespace(

            ip=src_ip,

            prediction=attack,

            confidence=confidence_percent,

            risk_score=score,

            features=features

        )


        try:

            response = guardian.respond(
                dna
            )

        except Exception as error:

            print(
                f"⚠️ Guardian response failed: {error}"
            )

            response = {}


        if not isinstance(
            response,
            dict
        ):

            response = {}


        # ====================================================
        # FIREWALL ENFORCEMENT RESULT
        # ====================================================

        firewall_enforced = bool(
            response.get(
                "firewall_enforced",
                False
            )
        )


        # ====================================================
        # ONLINE LEARNING
        # ====================================================
        #
        # IMPORTANT:
        # "attack" is the final detector decision. It is NOT
        # independently verified ground truth.
        #
        # Do not train the online model from its own prediction.
        # Trusted labels from controlled simulations/evaluation
        # will be supplied separately.
        # ====================================================

        ground_truth_label = None

        if ground_truth_label is not None:

            try:

                bot.learn(
                    features,
                    ground_truth_label
                )

            except Exception as error:

                print(
                    f"⚠️ Learning update failed: {error}"
                )

        else:

            print(
                "ℹ️ Online learning skipped: "
                "no verified ground-truth label"
            )


        # ====================================================
        # LOG
        # ====================================================

        try:

            write_log(
                response
            )

        except Exception as error:

            print(
                f"⚠️ Log write failed: {error}"
            )


        # ====================================================
        # GUARDIAN VALUES
        # ====================================================

        guardian_action = str(
            response.get(
                "action",
                "MONITOR"
            )
            or
            "MONITOR"
        ).strip().upper()


        guardian_reason = str(
            response.get(
                "reason",
                "The detection engine identified network activity."
            )
            or
            "The detection engine identified network activity."
        )


        guardian_prediction = normalize_attack(
            response.get(
                "prediction",
                attack
            )
        )


        guardian_confidence = normalize_confidence(
            response.get(
                "confidence",
                confidence_percent
            )
        )


        guardian_risk = safe_float(
            response.get(
                "risk_score",
                score
            ),
            score
        )


        guardian_risk = round(
            max(
                0,
                min(
                    100,
                    guardian_risk
                )
            ),
            2
        )


        # ====================================================
        # AUTHORITATIVE ATTACK
        # ====================================================

        authoritative_attack = attack


        # ====================================================
        # NETFLOW VALUES
        # ====================================================

        flow_packet_count = get_value(
            features,
            "packet_count",
            "packets",
            default=packet_count
        )


        flow_packet_count = safe_int(
            flow_packet_count,
            packet_count
        )


        flow_packets_per_second = get_value(
            features,
            "packets_per_second",
            "pps",
            "Flow Packets/s",
            default=packets_per_second
        )


        flow_packets_per_second = safe_float(
            flow_packets_per_second,
            packets_per_second
        )


        flow_bytes_per_second = get_value(
            features,
            "bytes_per_second",
            "bps",
            "Flow Bytes/s",
            default=bytes_per_second
        )


        flow_bytes_per_second = safe_float(
            flow_bytes_per_second,
            bytes_per_second
        )


        flow_duration = get_value(
            features,
            "duration",
            default=duration
        )


        flow_duration = safe_float(
            flow_duration,
            duration
        )


        if flow_duration <= 0:

            flow_duration = 1


        flow_total_bytes = get_value(
            features,
            "total_bytes",
            "bytes",
            default=total_bytes
        )


        flow_total_bytes = safe_float(
            flow_total_bytes,
            total_bytes
        )


        flow_count = get_value(
            features,
            "flow_count",
            default=1
        )


        flow_count = safe_int(
            flow_count,
            1
        )


        # ====================================================
        # COMPLETE NETFLOW OBJECT
        # ====================================================

        netflow = {

            "packet_count":
                flow_packet_count,

            "packets_per_second":
                round(
                    flow_packets_per_second,
                    2
                ),

            "duration":
                round(
                    flow_duration,
                    2
                ),

            "bytes_per_second":
                round(
                    flow_bytes_per_second,
                    2
                ),

            "total_bytes":
                flow_total_bytes,

            "flow_count":
                flow_count,

            "avg_packet_size":
                round(
                    avg_packet_size,
                    2
                )

        }


        # ====================================================
        # COMPLETE PACKET OBJECT
        # ====================================================

        packet_data = {

            "src_ip":
                src_ip,

            "dst_ip":
                dst_ip,

            "src_port":
                src_port,

            "dst_port":
                dst_port,

            "protocol":
                protocol,

            "packet_size":
                packet_size,

            "timestamp":
                timestamp,

            "payload":
                payload_info

        }


        # ====================================================
        # THREAT INTELLIGENCE
        # ====================================================

        intel = {

            "reputation":
                "UNKNOWN",

            "known_threat":
                False,

            "country":
                "-",

            "isp":
                "-"

        }


        # ====================================================
        # FIREWALL INFORMATION
        # ====================================================

        firewall_action = (
            guardian_action
        )

        firewall_enforced = bool(
            response.get(
                "firewall_enforced",
                False
            )
        )

        firewall_result_status = (
            response.get(
                "firewall_status",
                "NOT_BLOCKED"
            )
        )

        # ----------------------------------------------------
        # Determine firewall rule
        # ----------------------------------------------------

        firewall_rule = (
            "DROP TRAFFIC"
            if firewall_action == "BLOCK"
            else
            "ISOLATE SOURCE"
            if firewall_action == "ISOLATE"
            else
            "QUARANTINE SOURCE"
            if firewall_action == "QUARANTINE"
            else
            "MONITOR TRAFFIC"
        )

        # ----------------------------------------------------
        # Actual enforcement status
        # ----------------------------------------------------

        if firewall_enforced:

            firewall_status = (
                "BLOCKED"
                if firewall_action == "BLOCK"
                else
                "ISOLATED"
                if firewall_action == "ISOLATE"
                else
                "QUARANTINED"
                if firewall_action == "QUARANTINE"
                else
                firewall_result_status
            )

        else:

            if firewall_action in (
                "BLOCK",
                "ISOLATE",
                "QUARANTINE"
            ):

                firewall_status = (
                    "ENFORCEMENT_FAILED"
                )

            else:

                firewall_status = (
                    "MONITORED"
                )

        firewall = {

            "action":
                firewall_action,

            "target":
                src_ip,

            "source_ip":
                src_ip,

            "destination_ip":
                dst_ip,

            "source_port":
                src_port,

            "destination_port":
                dst_port,

            "protocol":
                protocol,

            "rule":
                firewall_rule,

            "status":
                firewall_status,

            "enforced":
                firewall_enforced

        }


        # ====================================================
        # SECURITY EVENT
        # ====================================================
        #
        # attack       = authoritative final decision
        # prediction   = same authoritative final decision
        #
        # AI prediction is stored separately under ai.
        # Guardian prediction is stored separately under
        # guardian.
        #
        # ====================================================

        security_event = {

            "event_type":
                "THREAT_DETECTED",

            "time":
                response.get(
                    "time",
                    timestamp
                ),

            "ip":
                src_ip,

            "source":
                src_ip,

            "destination":
                dst_ip,


            # ------------------------------------------------
            # AUTHORITATIVE FINAL DECISION
            # ------------------------------------------------

            "attack":
                authoritative_attack,

            "prediction":
                authoritative_attack,


            # ------------------------------------------------
            # AI INFORMATION
            # ------------------------------------------------

            "confidence":
                confidence_percent,

            "ai_attack":
                ai_attack,

            "ai_confidence":
                confidence_percent,


            # ------------------------------------------------
            # RISK
            # ------------------------------------------------

            "score":
                score,

            "risk_score":
                score,

            "risk_level":
                level,


            # ------------------------------------------------
            # DEFENDER
            # ------------------------------------------------

            "action":
                guardian_action,

            "reason":
                guardian_reason,


            # ------------------------------------------------
            # FLOW
            # ------------------------------------------------

            "packets":
                flow_packet_count,

            "threats":
                (
                    1
                    if not is_benign(
                        authoritative_attack
                    )
                    else
                    0
                ),

            "neutralized":
            (
                1
                if firewall_enforced
                else
                0
            ),

            # ------------------------------------------------
            # PACKET
            # ------------------------------------------------

            "packet":
                packet_data,


            # ------------------------------------------------
            # NETFLOW
            # ------------------------------------------------

            "netflow":
                netflow,


            # ------------------------------------------------
            # INTELLIGENCE
            # ------------------------------------------------

            "intel":
                intel,


            # ------------------------------------------------
            # GUARDIAN
            # ------------------------------------------------

            "guardian": {

                "prediction":
                    guardian_prediction,

                "confidence":
                    guardian_confidence,

                "risk_score":
                    guardian_risk,

                "action":
                    guardian_action,

                "reason":
                    guardian_reason

            },


            # ------------------------------------------------
            # FIREWALL
            # ------------------------------------------------

            "firewall":
                firewall,


            # ------------------------------------------------
            # ML RESULT
            # ------------------------------------------------

            "ml":
                result,


            # ------------------------------------------------
            # RAW AI RESULT
            # ------------------------------------------------

            "ai":
                ai_result,


            # ------------------------------------------------
            # EVIDENCE
            # ------------------------------------------------

            "evidence": {

                "sql_payload":
                    sql_payload_evidence,

                "ddos":
                    ddos_evidence,

                "port_scan":
                    scan_evidence,

                "brute_force":
                    brute_evidence,

                "unique_ports":
                    unique_ports_value,

                "scan_attempts":
                    scan_attempts_value,

                "syn_count":
                    syn_count_value

            }

        }


        # ====================================================
        # ATTACK CORRELATION
        # ====================================================

        correlation_result = {
            "correlated": False,
            "multi_stage": False,
            "correlation_id": None,
            "source_ip": src_ip,
            "event_count": 0,
            "distinct_attack_count": 0,
            "distinct_stage_count": 0,
            "related_attack_types": [],
            "attack_stages": [],
            "first_seen": None,
            "last_seen": None,
            "related_incident_ids": [],
            "attack_chain": []
        }


        try:

            correlation_result = (
                attack_correlator.correlate(
                    security_event
                )
            )

            security_event["correlation"] = (
                correlation_result
            )


            if correlation_result.get(
                "correlated",
                False
            ):

                print(
                    "\n🔗 ATTACK CORRELATION DETECTED"
                )

                print(
                    "   Correlation ID   : "
                    f"{correlation_result.get('correlation_id')}"
                )

                print(
                    "   Source IP        : "
                    f"{correlation_result.get('source_ip')}"
                )

                print(
                    "   Event Count      : "
                    f"{correlation_result.get('event_count')}"
                )

                print(
                    "   Attack Types     : "
                    f"{correlation_result.get('related_attack_types')}"
                )

                print(
                    "   Attack Stages    : "
                    f"{correlation_result.get('attack_stages')}"
                )

                print(
                    "   Multi-stage      : "
                    f"{correlation_result.get('multi_stage')}"
                )

            else:

                print(
                    "ℹ️ No attack correlation yet"
                )


        except Exception as error:

            print(
                f"⚠️ Attack correlation failed: {error}"
            )

            security_event["correlation"] = (
                correlation_result
            )


        # ====================================================
        # INCIDENT MANAGEMENT
        # ====================================================

        incident_id = None


        try:

            incident_id = create_incident(
                security_event
            )

        except Exception as error:

            print(
                f"⚠️ Incident creation failed: {error}"
            )


        if incident_id:

            security_event["incident_id"] = (
                incident_id
            )


            print(
                f"🚨 Incident linked: {incident_id}"
            )

        else:

            print(
                "ℹ️ No incident created for this event"
            )


        # ====================================================
        # UPDATE CORRELATION WITH INCIDENT ID
        # ====================================================

        if incident_id:

            try:

                correlation_data = (
                    security_event.get(
                        "correlation"
                    )
                )

                if isinstance(
                    correlation_data,
                    dict
                ):

                    correlation_data[
                        "current_incident_id"
                    ] = incident_id

                    security_event[
                        "correlation"
                    ] = correlation_data

            except Exception as error:

                print(
                    "⚠️ Correlation incident "
                    f"link failed: {error}"
                )


        # ====================================================
        # SEND SECURITY EVENT
        # ====================================================


        try:

            emit_security_event(
                security_event
            )

        except Exception as error:

            print(
                f"⚠️ Security event emission failed: {error}"
            )


        print(
            "\n🛡️ Sending COMPLETE Security Event"
        )


        print(
            json.dumps(
                security_event,
                indent=2,
                default=str
            )
        )


        # ====================================================
        # TRAFFIC EVENT
        # ====================================================

        traffic_event = {

            "event_type":
                "NETWORK_PACKET",

            "time":
                timestamp,

            "src_ip":
                src_ip,

            "src_port":
                src_port,

            "dst_ip":
                dst_ip,

            "dst_port":
                dst_port,

            "protocol":
                protocol,

            "packet_size":
                packet_size,

            "payload":
                payload_info,

            "flow":
                netflow,

            "attack":
                authoritative_attack,

            "ai": {

                "prediction":
                    ai_attack,

                "confidence":
                    confidence_percent

            },

            "guardian": {

                "prediction":
                    guardian_prediction,

                "confidence":
                    guardian_confidence,

                "risk_score":
                    guardian_risk,

                "action":
                    guardian_action

            },

            "firewall":
                firewall

        }


        try:

            emit_traffic_event(
                traffic_event
            )

        except Exception as error:

            print(
                f"⚠️ Traffic event emission failed: {error}"
            )


        print(
            "\n📡 Sending Traffic Event"
        )


        print(
            json.dumps(
                traffic_event,
                indent=2,
                default=str
            )
        )


        # ====================================================
        # TERMINAL SUMMARY
        # ====================================================

        print(
            "\n"
            + "=" * 70
        )


        print(
            "🛡️ AI NETWORK DEFENCE"
        )


        print(
            "=" * 70
        )


        print(
            f"Time             : {timestamp}"
        )


        print(
            f"Source IP        : {src_ip}"
        )


        print(
            f"Destination      : {dst_ip}"
        )


        print(
            f"Protocol         : {protocol}"
        )


        print(
            f"Source Port      : {src_port}"
        )


        print(
            f"Destination Port : {dst_port}"
        )


        print(
            f"Packet Size      : {packet_size}"
        )


        print(
            f"Payload Length   : {payload_info['length']}"
        )


        print(
            f"AI Prediction    : {ai_attack}"
        )


        print(
            f"AI Confidence    : {confidence_percent}%"
        )


        print(
            f"Rule Prediction  : {rule_attack}"
        )


        print(
            f"FINAL ATTACK     : {authoritative_attack}"
        )


        print(
            f"Threat Score     : {score}/100"
        )


        print(
            f"Threat Level     : {level}"
        )


        print(
            f"Guardian Action  : {guardian_action}"
        )


        print(
            f"Incident ID      : {incident_id or 'NONE'}"
        )


        print(
            "=" * 70
        )


    except Exception as error:

        # ====================================================
        # NEVER ALLOW ONE BAD PACKET TO STOP CAPTURE
        # ====================================================

        print(
            "\n❌ Packet processing error:",
            error
        )


# ============================================================
# PACKET CAPTURE
# ============================================================

def start_capture():

    print(
        "\n"
        + "=" * 70
    )


    print(
        "🚀 Packet Capture Thread Started"
    )


    print(
        "🌐 Interface: en0"
    )


    print(
        "🧠 Hybrid AI + Rule Detection: ENABLED"
    )


    print(
        "🛡️ Evidence-Based Risk Engine: ENABLED"
    )


    print(
        "=" * 70
    )


    sniff(

        iface="en0",

        prn=process_packet,

        store=False

    )


# ============================================================
# MAIN
# ============================================================

if __name__ == "__main__":

    start_capture()