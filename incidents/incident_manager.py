import sqlite3
import json
from datetime import datetime

from database.db import get_connection


# ============================================================
# INCIDENT DATABASE INITIALIZATION
# ============================================================

def initialize_incident_table():

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS incidents (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            incident_id TEXT UNIQUE NOT NULL,

            created_at TEXT NOT NULL,

            updated_at TEXT NOT NULL,

            status TEXT NOT NULL DEFAULT 'OPEN',

            severity TEXT NOT NULL DEFAULT 'LOW',

            attack_type TEXT,

            source_ip TEXT,

            destination_ip TEXT,

            source_port INTEGER,

            destination_port INTEGER,

            protocol TEXT,

            packet_size INTEGER,

            risk_score REAL DEFAULT 0,

            ai_confidence REAL DEFAULT 0,

            action TEXT,

            reason TEXT,

            assigned_to TEXT DEFAULT 'SOC Analyst',

            notes TEXT DEFAULT '',

            event_json TEXT

        )
    """)

    connection.commit()
    connection.close()

    print("✅ Incident database initialized")


# ============================================================
# INCIDENT ID
# ============================================================

def generate_incident_id():

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT id
        FROM incidents
        ORDER BY id DESC
        LIMIT 1
    """)

    row = cursor.fetchone()

    connection.close()

    if row is None:
        number = 1
    else:
        number = row[0] + 1

    return f"INC-{number:06d}"


# ============================================================
# SEVERITY
# ============================================================

def calculate_severity(risk_score):

    try:

        risk_score = float(risk_score)

    except (
        TypeError,
        ValueError
    ):

        risk_score = 0


    if risk_score >= 80:

        return "CRITICAL"

    elif risk_score >= 50:

        return "HIGH"

    elif risk_score >= 20:

        return "MEDIUM"

    else:

        return "LOW"


# ============================================================
# CREATE INCIDENT
# ============================================================

def create_incident(event):

    if not isinstance(event, dict):

        return None


    # ========================================================
    # ATTACK CLASSIFICATION
    # ========================================================

    attack = str(
        event.get(
            "attack",
            event.get(
                "prediction",
                "BENIGN"
            )
        )
    ).strip().upper()


    # ========================================================
    # BENIGN TRAFFIC MUST NEVER CREATE AN INCIDENT
    # ========================================================

    benign_values = (
        "BENIGN",
        "NORMAL",
        "NONE",
        "NO THREAT"
    )


    if attack in benign_values:

        print(
            f"ℹ️ BENIGN event ignored: {attack}"
        )

        return None


    # ========================================================
    # RISK SCORE
    # ========================================================

    risk_score = event.get(
        "risk_score",
        event.get(
            "score",
            0
        )
    )


    try:

        risk_score = float(
            risk_score
        )

    except (
        TypeError,
        ValueError
    ):

        risk_score = 0


    # ========================================================
    # SEVERITY
    # ========================================================

    severity = calculate_severity(
        risk_score
    )


    # ========================================================
    # LOW-RISK UNKNOWN EVENTS
    # ========================================================

    if severity == "LOW":

        print(
            f"ℹ️ Low-risk event ignored: "
            f"risk={risk_score}"
        )

        return None


    # ========================================================
    # PACKET INFORMATION
    # ========================================================

    packet = event.get(
        "packet",
        {}
    )


    if not isinstance(packet, dict):

        packet = {}


    # ========================================================
    # GENERATE INCIDENT ID
    # ========================================================

    incident_id = generate_incident_id()


    now = datetime.now().isoformat(
        timespec="seconds"
    )


    # ========================================================
    # LINK INCIDENT ID TO SECURITY EVENT
    # ========================================================

    event["incident_id"] = incident_id


    # ========================================================
    # SERIALIZE COMPLETE SECURITY EVENT
    # ========================================================

    try:

        event_json = json.dumps(
            event,
            default=str
        )

    except (
        TypeError,
        ValueError
    ):

        event_json = json.dumps({
            "error":
                "Unable to serialize event",

            "incident_id":
                incident_id
        })


    # ========================================================
    # DATABASE CONNECTION
    # ========================================================

    connection = get_connection()
    cursor = connection.cursor()


    # ========================================================
    # INSERT INCIDENT
    # ========================================================

    cursor.execute("""
        INSERT INTO incidents (

            incident_id,

            created_at,

            updated_at,

            status,

            severity,

            attack_type,

            source_ip,

            destination_ip,

            source_port,

            destination_port,

            protocol,

            packet_size,

            risk_score,

            ai_confidence,

            action,

            reason,

            assigned_to,

            notes,

            event_json

        )

        VALUES (

            ?,
            ?,
            ?,
            ?,
            ?,
            ?,
            ?,
            ?,
            ?,
            ?,
            ?,
            ?,
            ?,
            ?,
            ?,
            ?,
            ?,
            ?,
            ?

        )

    """, (

        incident_id,

        now,

        now,

        "OPEN",

        severity,

        attack,

        packet.get(
            "src_ip",
            event.get(
                "source",
                event.get(
                    "ip",
                    "-"
                )
            )
        ),

        packet.get(
            "dst_ip",
            "-"
        ),

        packet.get(
            "src_port",
            0
        ),

        packet.get(
            "dst_port",
            0
        ),

        packet.get(
            "protocol",
            "-"
        ),

        packet.get(
            "packet_size",
            0
        ),

        risk_score,

        event.get(
            "confidence",
            0
        ),

        (
            event.get(
                "guardian",
                {}
            ).get(
                "action"
            )
            or event.get(
                "action",
                "MONITOR"
            )
        ),

        (
            event.get(
                "guardian",
                {}
            ).get(
                "reason"
            )
            or event.get(
                "reason",
                ""
            )
        ),

        "SOC Analyst",

        "",

        event_json

    ))


    connection.commit()
    connection.close()


    # ========================================================
    # LOG INCIDENT
    # ========================================================

    print(
        "\n🚨 INCIDENT CREATED"
    )

    print(
        f"   ID       : {incident_id}"
    )

    print(
        f"   Attack   : {attack}"
    )

    print(
        f"   Severity : {severity}"
    )

    print(
        f"   Risk     : {risk_score}"
    )

    print(
        f"   Source   : "
        f"{packet.get('src_ip', '-')}"
    )


    return incident_id


# ============================================================
# GET ALL INCIDENTS
# ============================================================

def get_incidents():

    connection = get_connection()

    connection.row_factory = sqlite3.Row

    cursor = connection.cursor()


    cursor.execute("""
        SELECT *
        FROM incidents
        ORDER BY id DESC
    """)


    rows = cursor.fetchall()


    incidents = [
        dict(row)
        for row in rows
    ]


    connection.close()


    return incidents


# ============================================================
# GET SINGLE INCIDENT
# ============================================================

def get_incident(
    incident_id
):

    connection = get_connection()

    connection.row_factory = sqlite3.Row

    cursor = connection.cursor()


    cursor.execute("""
        SELECT *
        FROM incidents
        WHERE incident_id = ?
    """, (
        incident_id,
    ))


    row = cursor.fetchone()

    connection.close()


    if row is None:

        return None


    incident = dict(row)


    # ========================================================
    # DECODE EVENT JSON
    # ========================================================

    if incident.get("event_json"):

        try:

            incident["event"] = json.loads(
                incident["event_json"]
            )

        except (
            json.JSONDecodeError,
            TypeError
        ):

            incident["event"] = {}

    else:

        incident["event"] = {}


    return incident


# ============================================================
# UPDATE INCIDENT STATUS
# ============================================================

def update_incident_status(
    incident_id,
    status
):

    allowed_statuses = {

        "OPEN",

        "INVESTIGATING",

        "CONTAINED",

        "RESOLVED"

    }


    status = str(
        status
    ).strip().upper()


    if status not in allowed_statuses:

        raise ValueError(
            f"Invalid incident status: {status}"
        )


    connection = get_connection()
    cursor = connection.cursor()


    cursor.execute("""
        UPDATE incidents

        SET

            status = ?,

            updated_at = ?

        WHERE incident_id = ?

    """, (

        status,

        datetime.now().isoformat(
            timespec="seconds"
        ),

        incident_id

    ))


    connection.commit()

    changed = cursor.rowcount

    connection.close()


    return changed > 0


# ============================================================
# UPDATE INCIDENT NOTES
# ============================================================

def update_incident_notes(
    incident_id,
    notes
):

    connection = get_connection()
    cursor = connection.cursor()


    cursor.execute("""
        UPDATE incidents

        SET

            notes = ?,

            updated_at = ?

        WHERE incident_id = ?

    """, (

        notes,

        datetime.now().isoformat(
            timespec="seconds"
        ),

        incident_id

    ))


    connection.commit()

    changed = cursor.rowcount

    connection.close()


    return changed > 0


# ============================================================
# INITIALIZE DATABASE
# ============================================================

initialize_incident_table()