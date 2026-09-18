import time
import json
import urllib.request
from datetime import datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

from detection.netflow_feature_extractor import NetFlowFeatureExtractor
from bots.guardian.guardian_bot import GuardianBot


# ============================================================
# CONFIGURATION
# ============================================================

DASHBOARD_URL = "http://127.0.0.1:5000"

extractor = NetFlowFeatureExtractor()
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

    flow = {

        "start_time": now,

        "last_seen": now + timedelta(seconds=4),

        # ----------------------------------------------------
        # Flow statistics
        # ----------------------------------------------------

        "packet_count": 900,

        "total_bytes": 600000,

        # ----------------------------------------------------
        # Forward / backward
        # ----------------------------------------------------

        "fwd_packet_count": 850,

        "bwd_packet_count": 50,

        "fwd_bytes": 550000,

        "bwd_bytes": 50000,

        # ----------------------------------------------------
        # Packet sizes
        # ----------------------------------------------------

        "packet_sizes": [
            650,
            700,
            800,
            900,
            1000
        ],

        # ----------------------------------------------------
        # TCP flags
        # ----------------------------------------------------

        "syn_count": 800,

        "ack_count": 100,

        "rst_count": 20,

        "fin_count": 5,

        "psh_count": 10,

        "urg_count": 0,

        # ----------------------------------------------------
        # Timing
        # ----------------------------------------------------

        "iat": [
            0.001,
            0.002,
            0.001,
            0.002
        ]
    }

    return flow


# ============================================================
# CALCULATE SIMULATION THREAT SCORE
# ============================================================

def calculate_simulation_score(features):

    score = 0

    if features["Flow Packets/s"] > 100:
        score += 30

    if features["Total Fwd Packets"] > 300:
        score += 30

    if features["Average Packet Size"] > 1200:
        score += 20

    if features["Flow Bytes/s"] > 100000:
        score += 20

    return min(score, 100)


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
        # Calculate threat score
        # ----------------------------------------------------

        score = calculate_simulation_score(
            features
        )

        # ----------------------------------------------------
        # Simulated AI prediction
        # ----------------------------------------------------

        prediction = (
            "Possible DDoS Escalation"
        )

        confidence = 96.0

        display_ai_analysis(
            prediction,
            confidence,
            score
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

            "attack": "DDoS",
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