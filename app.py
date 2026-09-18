from pathlib import Path
import json
from datetime import datetime

from flask import Flask, render_template, request, jsonify
from flask_socketio import SocketIO

from services.socket_service import initialize_socket
from capture.packet_capture import start_capture


# ============================================================
# PROJECT PATHS
# ============================================================

BASE_DIR = Path(__file__).resolve().parent

DASHBOARD_DIR = BASE_DIR / "dashboard"
TEMPLATE_DIR = DASHBOARD_DIR / "templates"
STATIC_DIR = DASHBOARD_DIR / "static"


# ============================================================
# DASHBOARD PATH CHECK
# ============================================================

print("\n" + "=" * 70)
print("🛡️ CYBER AI DASHBOARD PATH CHECK")
print("=" * 70)

print("Project directory :", BASE_DIR)
print("Dashboard         :", DASHBOARD_DIR)
print("Templates         :", TEMPLATE_DIR)
print("Static            :", STATIC_DIR)

print(
    "index.html exists :",
    (TEMPLATE_DIR / "index.html").exists()
)

print(
    "style.css exists  :",
    (STATIC_DIR / "css" / "style.css").exists()
)

print(
    "dashboard.js      :",
    (STATIC_DIR / "js" / "dashboard.js").exists()
)

print(
    "app.js             :",
    (STATIC_DIR / "js" / "app.js").exists()
)

print("=" * 70)


# ============================================================
# FLASK APPLICATION
# ============================================================

app = Flask(
    __name__,
    template_folder=str(TEMPLATE_DIR),
    static_folder=str(STATIC_DIR)
)

app.config["SECRET_KEY"] = "cyber-ai"


# ============================================================
# SOCKET.IO
# ============================================================

socketio = SocketIO(
    app,
    cors_allowed_origins="*",
    async_mode="threading",
    logger=True,
    engineio_logger=True
)

initialize_socket(socketio)


# ============================================================
# DASHBOARD COUNTERS
# ============================================================

packet_count = 0
threat_count = 0
neutralized = 0


# ============================================================
# UTILITY FUNCTIONS
# ============================================================

def safe_number(value, default=0):
    """
    Safely convert a value to a number.
    """

    if value is None:
        return default

    try:
        return float(value)

    except (
        TypeError,
        ValueError
    ):
        return default


def normalize_confidence(value):
    """
    Normalize AI confidence.

    Supports:

        0.96  -> 96
        96    -> 96
        "96%" -> 96
    """

    if value is None:
        return 0

    if isinstance(value, str):

        value = value.strip()

        if value.endswith("%"):

            value = value[:-1]

    try:

        confidence = float(value)

    except (
        TypeError,
        ValueError
    ):

        return 0

    # Model probability
    if 0 <= confidence <= 1:

        confidence *= 100

    return round(
        max(
            0,
            min(
                100,
                confidence
            )
        ),
        2
    )


def normalize_packet(event):
    """
    Build one consistent packet structure.

    Supports both:

        event["packet"]

    and flat event fields:

        src_ip
        dst_ip
        protocol
        src_port
        dst_port
        packet_size
    """

    packet = event.get(
        "packet"
    )

    if not isinstance(
        packet,
        dict
    ):

        packet = {}


    return {

        "src_ip": packet.get(
            "src_ip",
            event.get(
                "src_ip",
                event.get(
                    "source_ip",
                    event.get(
                        "ip",
                        "-"
                    )
                )
            )
        ),

        "dst_ip": packet.get(
            "dst_ip",
            event.get(
                "dst_ip",
                event.get(
                    "destination_ip",
                    "-"
                )
            )
        ),

        "src_port": packet.get(
            "src_port",
            event.get(
                "src_port",
                event.get(
                    "source_port",
                    0
                )
            )
        ),

        "dst_port": packet.get(
            "dst_port",
            event.get(
                "dst_port",
                event.get(
                    "destination_port",
                    0
                )
            )
        ),

        "protocol": packet.get(
            "protocol",
            event.get(
                "protocol",
                "-"
            )
        ),

        "packet_size": packet.get(
            "packet_size",
            event.get(
                "packet_size",
                event.get(
                    "size",
                    0
                )
            )
        ),

        "flags": packet.get(
            "flags",
            event.get(
                "flags",
                {}
            )
        )

    }


def normalize_netflow(event):
    """
    Normalize NetFlow / behavioral features.
    """

    flow = event.get(
        "netflow"
    )

    if not isinstance(
        flow,
        dict
    ):

        flow = event.get(
            "features",
            {}
        )

    if not isinstance(
        flow,
        dict
    ):

        flow = {}


    packet = normalize_packet(
        event
    )


    packet_size = safe_number(
        packet.get(
            "packet_size",
            0
        )
    )


    packet_count_value = flow.get(
        "packet_count",
        flow.get(
            "packets",
            1
        )
    )


    total_bytes = flow.get(
        "total_bytes",
        flow.get(
            "bytes",
            packet_size
        )
    )


    duration = flow.get(
        "duration",
        1
    )


    duration_number = safe_number(
        duration,
        1
    )


    if duration_number <= 0:

        duration_number = 1


    packets_number = safe_number(
        packet_count_value,
        1
    )


    bytes_number = safe_number(
        total_bytes,
        packet_size
    )


    pps = flow.get(
        "packets_per_second",
        flow.get(
            "pps",
            packets_number / duration_number
        )
    )


    bps = flow.get(
        "bytes_per_second",
        flow.get(
            "bps",
            bytes_number / duration_number
        )
    )


    return {

        "packet_count": packet_count_value,

        "packets_per_second": round(
            safe_number(
                pps
            ),
            2
        ),

        "duration": round(
            duration_number,
            2
        ),

        "bytes_per_second": round(
            safe_number(
                bps
            ),
            2
        ),

        "total_bytes": bytes_number,

        "flow_count": flow.get(
            "flow_count",
            1
        )

    }


def normalize_guardian(event, action, risk_score, reason):
    """
    Normalize Guardian Bot information.
    """

    guardian = event.get(
        "guardian",
        {}
    )

    if not isinstance(
        guardian,
        dict
    ):

        guardian = {}


    return {

        "prediction": guardian.get(
            "prediction",
            event.get(
                "prediction",
                event.get(
                    "attack",
                    "UNKNOWN"
                )
            )
        ),

        "confidence": normalize_confidence(
            guardian.get(
                "confidence",
                event.get(
                    "confidence",
                    0
                )
            )
        ),

        "risk_score": guardian.get(
            "risk_score",
            risk_score
        ),

        "action": guardian.get(
            "action",
            action
        ),

        "reason": guardian.get(
            "reason",
            reason
        )

    }


def normalize_intelligence(event):
    """
    Normalize Threat Intelligence information.
    """

    intel = event.get(
        "intel",
        event.get(
            "threat_intelligence",
            {}
        )
    )

    if not isinstance(
        intel,
        dict
    ):

        intel = {}


    return {

        "reputation": intel.get(
            "reputation",
            "UNKNOWN"
        ),

        "known_threat": intel.get(
            "known_threat",
            False
        ),

        "country": intel.get(
            "country",
            "-"
        ),

        "isp": intel.get(
            "isp",
            "-"
        )

    }


def build_security_event(event):
    """
    Convert any incoming detection event into
    one consistent dashboard event.
    """

    packet = normalize_packet(
        event
    )

    netflow = normalize_netflow(
        event
    )


    attack = str(
        event.get(
            "attack",
            event.get(
                "prediction",
                "BENIGN"
            )
        )
    ).upper()


    prediction = str(
        event.get(
            "prediction",
            attack
        )
    ).upper()


    confidence = normalize_confidence(
        event.get(
            "confidence",
            event.get(
                "ai_confidence",
                0
            )
        )
    )


    risk_score = safe_number(
        event.get(
            "risk_score",
            event.get(
                "score",
                event.get(
                    "risk",
                    0
                )
            )
        )
    )


    risk_score = round(
        max(
            0,
            min(
                100,
                risk_score
            )
        ),
        2
    )


    action = str(
        event.get(
            "action",
            "MONITOR"
        )
    ).upper()


    reason = event.get(
        "reason",
        "The detection engine identified network activity."
    )


    guardian = normalize_guardian(
        event,
        action,
        risk_score,
        reason
    )


    firewall = event.get(
        "firewall",
        {}
    )

    if not isinstance(
        firewall,
        dict
    ):

        firewall = {}


    intel = normalize_intelligence(
        event
    )


    source_ip = packet.get(
        "src_ip",
        "-"
    )


    return {

        # ====================================================
        # CORE
        # ====================================================

        "time": event.get(
            "time",
            datetime.now().strftime(
                "%H:%M:%S"
            )
        ),

        "ip": source_ip,

        "source": source_ip,

        "attack": attack,

        "prediction": prediction,

        "confidence": confidence,

        "score": risk_score,

        "risk_score": risk_score,

        "action": action,

        "reason": reason,


        # ====================================================
        # COUNTERS
        # ====================================================

        "packets": packet_count,

        "threats": threat_count,

        "neutralized": neutralized,


        # ====================================================
        # PACKET
        # ====================================================

        "packet": packet,


        # ====================================================
        # NETFLOW
        # ====================================================

        "netflow": netflow,


        # ====================================================
        # THREAT INTELLIGENCE
        # ====================================================

        "intel": intel,


        # ====================================================
        # GUARDIAN
        # ====================================================

        "guardian": guardian,


        # ====================================================
        # FIREWALL
        # ====================================================

        "firewall": firewall,


        # ====================================================
        # PAYLOAD
        # ====================================================

        "payload": event.get(
            "payload",
            {}
        )

    }


# ============================================================
# MAIN DASHBOARD
# ============================================================

@app.route("/")
def index():

    return render_template(
        "index.html"
    )


# ============================================================
# SIMULATION SECURITY EVENT
# ============================================================

@app.route(
    "/api/simulation/event",
    methods=["POST"]
)
def simulation_event():

    global packet_count
    global threat_count
    global neutralized


    event = request.get_json(
        silent=True
    )


    if not event:

        return jsonify({

            "success": False,

            "error":
                "No event data received"

        }), 400


    print("\n" + "=" * 70)

    print(
        "🎬 SECURITY EVENT RECEIVED"
    )

    print("=" * 70)


    packet_increment = event.get(
        "packet_increment",
        1
    )


    try:

        packet_increment = int(
            packet_increment
        )

    except (
        TypeError,
        ValueError
    ):

        packet_increment = 1


    packet_count += packet_increment


    attack = str(
        event.get(
            "attack",
            event.get(
                "prediction",
                "BENIGN"
            )
        )
    ).upper()


    normal_values = {

        "NORMAL",
        "BENIGN",
        "NONE",
        "NO THREAT"

    }


    if attack not in normal_values:

        threat_count += 1


    action = str(
        event.get(
            "action",
            "MONITOR"
        )
    ).upper()


    if action in {

        "BLOCK",
        "ISOLATE",
        "QUARANTINE"

    }:

        neutralized += 1


    security_event = build_security_event(
        event
    )


    # ========================================================
    # UPDATE COUNTERS IN EVENT
    # ========================================================

    security_event["packets"] = packet_count

    security_event["threats"] = threat_count

    security_event["neutralized"] = neutralized


    # ========================================================
    # LOG
    # ========================================================

    print(
        "Prediction  :",
        security_event["prediction"]
    )

    print(
        "Confidence  :",
        security_event["confidence"],
        "%"
    )

    print(
        "Risk Score  :",
        security_event["risk_score"]
    )

    print(
        "Action      :",
        security_event["action"]
    )


    print("\n🔍 PACKET")

    print(
        "Source IP       :",
        security_event["packet"]["src_ip"]
    )

    print(
        "Destination IP  :",
        security_event["packet"]["dst_ip"]
    )

    print(
        "Protocol        :",
        security_event["packet"]["protocol"]
    )

    print(
        "Source Port     :",
        security_event["packet"]["src_port"]
    )

    print(
        "Destination Port:",
        security_event["packet"]["dst_port"]
    )

    print(
        "Packet Size     :",
        security_event["packet"]["packet_size"]
    )


    print("\n📊 NETFLOW")

    print(
        security_event["netflow"]
    )


    # ========================================================
    # SOCKET.IO
    # ========================================================

    socketio.emit(
        "security_event",
        security_event,
        namespace="/"
    )


    print(
        "✅ Complete security event sent"
    )


    return jsonify({

        "success": True,

        "event": security_event

    })



# ============================================================
# E4 NEUTRALIZATION RESULTS -> DASHBOARD
# ============================================================

@app.route(
    "/api/simulation/e4",
    methods=["GET", "POST"]
)
def simulation_e4():

    global packet_count
    global threat_count
    global neutralized

    metrics_path = BASE_DIR / "reports" / "e4_neutralization_metrics.json"

    if not metrics_path.exists():
        return jsonify({
            "success": False,
            "error": "E4 metrics file not found. Run reports/run_e4_neutralization.py first."
        }), 404

    try:
        metrics = json.loads(
            metrics_path.read_text(encoding="utf-8")
        )
    except (OSError, json.JSONDecodeError) as error:
        return jsonify({
            "success": False,
            "error": f"Could not read E4 metrics: {error}"
        }), 500

    trials = metrics.get("trials_detail", [])

    if not isinstance(trials, list) or not trials:
        return jsonify({
            "success": False,
            "error": "E4 metrics contain no trial results."
        }), 422

    # A dashboard simulation is a fresh presentation of the completed,
    # controlled experiment. It does NOT re-run sudo/pfctl from Flask.
    packet_count = 0
    threat_count = 0
    neutralized = 0

    published = []

    for trial in trials:

        packet_count += 1
        threat_count += 1

        if trial.get("guardian_action") in {
            "BLOCK",
            "ISOLATE",
            "QUARANTINE"
        }:
            neutralized += 1

        event = {
            "event_id": f"E4-{trial.get('trial', len(published) + 1):03d}",
            "simulation": "E4 Automated Threat Neutralization",
            "simulation_id": "E4",
            "simulation_source": "E4_REPORT",
            "source": trial.get("test_ip", "192.0.2.0"),
            "attack": trial.get("prediction", "DDoS"),
            "prediction": trial.get("prediction", "DDoS"),
            "confidence": trial.get("confidence_percent", 0),
            "risk_score": trial.get("risk_score", 0),
            "score": trial.get("risk_score", 0),
            "action": trial.get("guardian_action", "MONITOR"),
            "reason": "E4 controlled DDoS neutralization trial",
            "packet_increment": 1,
            "packet": {
                "src_ip": trial.get("test_ip", "-"),
                "dst_ip": "198.51.100.10",
                "src_port": 0,
                "dst_port": 80,
                "protocol": "TCP",
                "packet_size": 0
            },
            "guardian": {
                "action": trial.get("guardian_action", "MONITOR"),
                "risk_score": trial.get("risk_score", 0),
                "reason": "E4 controlled DDoS neutralization trial"
            },
            "firewall": {
                "status": trial.get("firewall_status", "UNKNOWN"),
                "enforced": bool(trial.get("firewall_enforced", False)),
                "pf_verified": bool(trial.get("pf_independent_verification", False)),
                "cleanup_verified": bool(trial.get("cleanup_verified", False))
            },
            "e4": {
                "trial": trial.get("trial"),
                "ground_truth": trial.get("ground_truth"),
                "guardian_pf_ms": trial.get("guardian_pf_ms"),
                "total_ai_to_pf_ms": trial.get("total_ai_to_pf_ms"),
                "pf_verification_ms": trial.get("pf_verification_ms"),
                "cleanup_verified": trial.get("cleanup_verified")
            },
            "packets": packet_count,
            "threats": threat_count,
            "neutralized": neutralized,
            "time": datetime.now().strftime("%H:%M:%S")
        }

        socketio.emit(
            "security_event",
            build_security_event(event),
            namespace="/"
        )

        socketio.emit(
            "simulation_event",
            event,
            namespace="/"
        )

        published.append(event)

    summary = {
        "experiment": metrics.get(
            "experiment",
            "E4 Automated Threat Neutralization"
        ),
        "scenario": metrics.get("scenario", "DDoS"),
        "trials": metrics.get("trials", len(trials)),
        "successful_enforcement_trials": metrics.get(
            "successful_enforcement_trials", 0
        ),
        "enforcement_success_rate_percent": metrics.get(
            "enforcement_success_rate_percent", 0
        ),
        "successful_pf_verification_trials": metrics.get(
            "successful_pf_verification_trials", 0
        ),
        "pf_verification_success_rate_percent": metrics.get(
            "pf_verification_success_rate_percent", 0
        ),
        "successful_cleanup_trials": metrics.get(
            "successful_cleanup_trials", 0
        ),
        "cleanup_success_rate_percent": metrics.get(
            "cleanup_success_rate_percent", 0
        ),
        "mean_total_response_ms": metrics.get(
            "total_response_latency_ms", {}
        ).get("mean", 0),
        "mean_guardian_pf_ms": metrics.get(
            "guardian_pf_latency_ms", {}
        ).get("mean", 0)
    }

    return jsonify({
        "success": True,
        "summary": summary,
        "trials": published
    })



# ============================================================
# SIMULATION TRAFFIC
# ============================================================

@app.route(
    "/api/simulation/traffic",
    methods=["POST"]
)
def simulation_traffic():

    packet = request.get_json(
        silent=True
    )


    if not packet:

        return jsonify({

            "success": False,

            "error":
                "No traffic data received"

        }), 400


    traffic_event = {

        "time": packet.get(
            "time",
            datetime.now().strftime(
                "%H:%M:%S"
            )
        ),

        "src_ip": packet.get(
            "src_ip",
            "-"
        ),

        "src_port": packet.get(
            "src_port",
            0
        ),

        "dst_ip": packet.get(
            "dst_ip",
            "-"
        ),

        "dst_port": packet.get(
            "dst_port",
            0
        ),

        "protocol": packet.get(
            "protocol",
            "UNKNOWN"
        ),

        "packet_size": packet.get(
            "packet_size",
            0
        ),

        "flags": packet.get(
            "flags",
            {}
        ),

        "payload": packet.get(
            "payload",
            {}
        )

    }


    print("\n📡 TRAFFIC EVENT")

    print(
        "Source      :",
        traffic_event["src_ip"]
    )

    print(
        "Destination :",
        traffic_event["dst_ip"]
    )

    print(
        "Protocol    :",
        traffic_event["protocol"]
    )

    print(
        "Size        :",
        traffic_event["packet_size"]
    )


    socketio.emit(
        "traffic",
        traffic_event,
        namespace="/"
    )


    print(
        "✅ Traffic event sent"
    )


    return jsonify({

        "success": True,

        "event": traffic_event

    })


# ============================================================
# HEALTH
# ============================================================

@app.route(
    "/api/health"
)
def health():

    return jsonify({

        "status": "running",

        "packets": packet_count,

        "threats": threat_count,

        "neutralized": neutralized

    })


# ============================================================
# RESET
# ============================================================

@app.route(
    "/api/reset",
    methods=["POST"]
)
def reset_dashboard():

    global packet_count
    global threat_count
    global neutralized


    packet_count = 0

    threat_count = 0

    neutralized = 0


    print(
        "\n🔄 Dashboard counters reset"
    )


    return jsonify({

        "success": True,

        "packets": 0,

        "threats": 0,

        "neutralized": 0

    })


# ============================================================
# REAL PACKET CAPTURE
# ============================================================

def start_packet_capture():

    print(
        "\n📡 Starting real packet capture..."
    )


    try:

        start_capture()

    except Exception as error:

        print(
            "\n❌ Packet capture error:",
            error
        )


# ============================================================
# MAIN
# ============================================================

if __name__ == "__main__":

    print("\n" + "=" * 70)

    print(
        "🛡️ CYBER AI SECURITY OPERATIONS CENTER"
    )

    print("=" * 70)

    print(
        "🌐 Dashboard : "
        "http://127.0.0.1:5001"
    )

    print(
        "📡 Socket.IO : Enabled"
    )

    print(
        "🎬 Simulation API : Enabled"
    )

    print(
        "🔍 Detailed Threat Analysis : Enabled"
    )

    print(
        "🔥 Firewall Response Tracking : Enabled"
    )

    print(
        "📁 Template directory :",
        TEMPLATE_DIR
    )

    print(
        "📁 Static directory   :",
        STATIC_DIR
    )

    print(
        "🚀 Starting server..."
    )

    print("=" * 70)


    # Start packet capture once
    socketio.start_background_task(
        start_packet_capture
    )


    socketio.run(
        app,
        host="0.0.0.0",
        port=5001,
        debug=True,
        use_reloader=False
    )