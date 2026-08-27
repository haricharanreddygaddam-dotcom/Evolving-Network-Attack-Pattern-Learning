import json
from scapy.all import sniff
from types import SimpleNamespace

from capture.packet_parser import parse_packet
from detection.flow_manager import update_flow
from detection.netflow_feature_extractor import NetFlowFeatureExtractor
from detection.ai_detector import AIDetector

from bots.learning_bot import LearningBot
from bots.guardian.guardian_bot import GuardianBot

from utils.threat_score import calculate_score
from utils.logger import write_log

from incidents.incident_manager import create_incident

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
# SAFE VALUE HELPERS
# ============================================================

def get_value(data, *keys, default=None):

    if not isinstance(data, dict):
        return default

    for key in keys:

        if key in data and data[key] is not None:
            return data[key]

    return default


def normalize_confidence(value):

    if value is None:
        return 0

    try:

        if isinstance(value, str):

            value = value.strip()

            if value.endswith("%"):
                value = value[:-1]

        value = float(value)

    except (
        TypeError,
        ValueError
    ):

        return 0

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
# PACKET PROCESSING
# ============================================================

def process_packet(packet):

    print("\n📦 Packet received")


    # ========================================================
    # PARSE PACKET
    # ========================================================

    info = parse_packet(packet)

    if not info:
        return


    # ========================================================
    # BASIC PACKET INFORMATION
    # ========================================================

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


    # ========================================================
    # UPDATE FLOW
    # ========================================================

    key, flow = update_flow(info)


    # ========================================================
    # EXTRACT NETFLOW FEATURES
    # ========================================================

    features = netflow_extractor.extract(flow)


    # ========================================================
    # COMPATIBILITY FEATURES
    # ========================================================

    packet_count = flow.get(
        "packet_count",
        0
    )

    total_bytes = flow.get(
        "total_bytes",
        0
    )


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


    if duration <= 0:
        duration = 1


    packet_sizes = flow.get(
        "packet_sizes",
        []
    )


    if packet_sizes:

        avg_packet_size = (
            sum(packet_sizes)
            /
            len(packet_sizes)
        )

    else:

        avg_packet_size = 0


    features["duration"] = duration

    features["packet_count"] = packet_count

    features["total_bytes"] = total_bytes

    features["avg_packet_size"] = avg_packet_size

    features["packets_per_second"] = (
        packet_count
        /
        duration
    )


    # ========================================================
    # ML PREDICTION
    # ========================================================

    result = bot.analyze(
        features
    )


    # ========================================================
    # AI DETECTION
    # ========================================================

    ai_result = ai_detector.detect(
        features
    )


    attack = ai_result.get(
        "attack",
        "BENIGN"
    )


    confidence = ai_result.get(
        "confidence",
        0
    )


    confidence_percent = normalize_confidence(
        confidence
    )


    # ========================================================
    # THREAT SCORE
    # ========================================================

    score = calculate_score(
        features
    )


    try:

        score = float(score)

    except (
        TypeError,
        ValueError
    ):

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


    # ========================================================
    # THREAT LEVEL
    # ========================================================

    if score >= 80:

        level = "CRITICAL"

    elif score >= 50:

        level = "HIGH"

    elif score >= 20:

        level = "MEDIUM"

    else:

        level = "LOW"


    # ========================================================
    # GUARDIAN DECISION DATA
    # ========================================================

    dna = SimpleNamespace(

        ip=src_ip,

        prediction=attack,

        confidence=confidence_percent,

        risk_score=score,

        features=features

    )


    # ========================================================
    # GUARDIAN RESPONSE
    # ========================================================

    response = guardian.respond(
        dna
    )


    # ========================================================
    # ONLINE LEARNING
    # ========================================================

    bot.learn(
        features,
        attack
    )


    # ========================================================
    # LOG
    # ========================================================

    write_log(
        response
    )


    # ========================================================
    # GUARDIAN VALUES
    # ========================================================

    guardian_action = response.get(
        "action",
        "MONITOR"
    )

    guardian_reason = response.get(
        "reason",
        "The detection engine identified network activity."
    )

    guardian_prediction = response.get(
        "prediction",
        attack
    )

    guardian_confidence = normalize_confidence(
        response.get(
            "confidence",
            confidence_percent
        )
    )

    guardian_risk = response.get(
        "risk_score",
        score
    )


    # ========================================================
    # NETFLOW VALUES
    # ========================================================

    flow_packet_count = get_value(
        features,
        "packet_count",
        "packets",
        default=packet_count
    )


    packets_per_second = get_value(
        features,
        "packets_per_second",
        "pps",
        default=(
            packet_count / duration
            if duration > 0
            else 0
        )
    )


    bytes_per_second = get_value(
        features,
        "bytes_per_second",
        "bps",
        default=(
            total_bytes / duration
            if duration > 0
            else 0
        )
    )


    flow_duration = get_value(
        features,
        "duration",
        default=duration
    )


    flow_total_bytes = get_value(
        features,
        "total_bytes",
        "bytes",
        default=total_bytes
    )


    flow_count = get_value(
        features,
        "flow_count",
        default=1
    )


    # ========================================================
    # COMPLETE NETFLOW OBJECT
    # ========================================================

    netflow = {

        "packet_count": flow_packet_count,

        "packets_per_second": round(
            float(packets_per_second),
            2
        ),

        "duration": round(
            float(flow_duration),
            2
        ),

        "bytes_per_second": round(
            float(bytes_per_second),
            2
        ),

        "total_bytes": flow_total_bytes,

        "flow_count": flow_count,

        "avg_packet_size": round(
            float(avg_packet_size),
            2
        )

    }


    # ========================================================
    # COMPLETE PACKET OBJECT
    # ========================================================

    packet_data = {

        "src_ip": src_ip,

        "dst_ip": dst_ip,

        "src_port": src_port,

        "dst_port": dst_port,

        "protocol": protocol,

        "packet_size": packet_size,

        "timestamp": timestamp

    }


    # ========================================================
    # THREAT INTELLIGENCE
    # ========================================================

    intel = {

        "reputation": "UNKNOWN",

        "known_threat": False,

        "country": "-",

        "isp": "-"

    }


    # ========================================================
    # FIREWALL INFORMATION
    # ========================================================

    firewall_action = guardian_action


    firewall = {

        "action": firewall_action,

        "target": src_ip,

        "status": (
            "BLOCKED"
            if firewall_action == "BLOCK"
            else "MONITORED"
        )

    }


    # ========================================================
    # SECURITY EVENT
    # ========================================================

    security_event = {

        "time": response.get(
            "time",
            timestamp
        ),

        "ip": src_ip,

        "source": src_ip,

        "attack": attack,

        "prediction": guardian_prediction,

        "confidence": confidence_percent,

        "score": score,

        "risk_score": score,

        "action": guardian_action,

        "reason": guardian_reason,

        "packets": flow_packet_count,

        "threats": (
            1
            if str(attack).upper()
            not in (
                "NORMAL",
                "BENIGN",
                "NONE",
                "NO THREAT"
            )
            else 0
        ),

        "neutralized": (
            1
            if guardian_action
            in (
                "BLOCK",
                "ISOLATE",
                "QUARANTINE"
            )
            else 0
        ),

        "packet": packet_data,

        "netflow": netflow,

        "intel": intel,

        "guardian": {

            "prediction": guardian_prediction,

            "confidence": guardian_confidence,

            "risk_score": guardian_risk,

            "action": guardian_action,

            "reason": guardian_reason

        },

        "firewall": firewall,

        "ml": result,

        "ai": ai_result

    }


    # ========================================================
    # INCIDENT MANAGEMENT
    # ========================================================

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


    # ========================================================
    # SEND SECURITY EVENT
    # ========================================================

    emit_security_event(
        security_event
    )


    print(
        "\n🛡️ Sending COMPLETE Security Event"
    )

    print(
        security_event
    )


    # ========================================================
    # TRAFFIC EVENT
    # ========================================================

    traffic_event = {

        "time": timestamp,

        "src_ip": src_ip,

        "src_port": src_port,

        "dst_ip": dst_ip,

        "dst_port": dst_port,

        "protocol": protocol,

        "packet_size": packet_size,

        "flow": netflow

    }


    emit_traffic_event(
        traffic_event
    )


    print(
        "\n📡 Sending Traffic Event"
    )

    print(
        traffic_event
    )


    # ========================================================
    # TERMINAL OUTPUT
    # ========================================================

    print(
        "\n" + "=" * 60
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
        f"Threat Score     : {score}/100"
    )

    print(
        f"Threat Level     : {level}"
    )

    print(
        f"Incident ID      : {incident_id or 'NONE'}"
    )


    print(
        "\nFLOW FEATURES"
    )

    print(
        features
    )


    print(
        "\nNETFLOW"
    )

    print(
        netflow
    )


    print(
        "\nML ANALYSIS"
    )

    print(
        result
    )


    print(
        "\nATTACK CLASSIFICATION"
    )

    print(
        attack
    )


    print(
        "\nGUARDIAN BOT"
    )

    print(
        "Prediction   :",
        guardian_prediction
    )

    print(
        "Confidence   :",
        f"{guardian_confidence}%"
    )

    print(
        "Risk Score   :",
        guardian_risk
    )

    print(
        "Action       :",
        guardian_action
    )

    print(
        "Reason       :",
        guardian_reason
    )


    print(
        "\n========== AI DETECTOR =========="
    )

    print(
        "Attack       :",
        attack
    )

    print(
        "Confidence   :",
        f"{confidence_percent}%"
    )

    print(
        "Target       :",
        src_ip
    )

    print(
        "=" * 60
    )


# ============================================================
# PACKET CAPTURE
# ============================================================

def start_capture():

    print(
        "🚀 Packet Capture Thread Started"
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