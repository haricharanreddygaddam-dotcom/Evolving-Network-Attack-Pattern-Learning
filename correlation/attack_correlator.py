"""
Attack Correlation Engine
=========================

Correlates security events originating from the same source IP
within a bounded time window.

The correlation state is persisted in SQLite so that attack-chain
information survives application restarts.

Guardian/PF remains responsible for immediate neutralization.
The correlator provides higher-level attack-chain intelligence.
"""

from __future__ import annotations

from collections import defaultdict, deque
from datetime import datetime, timedelta
from threading import RLock
from typing import Any, Dict, List
import json
import sqlite3
import uuid

from database.db import get_connection


# ============================================================
# CONFIGURATION
# ============================================================

CORRELATION_WINDOW_SECONDS = 300

MAX_EVENTS_PER_SOURCE = 100

MIN_CORRELATED_EVENTS = 2


# ============================================================
# ATTACK-STAGE MAPPING
# ============================================================

ATTACK_STAGES = {

    "PORT SCAN": "RECONNAISSANCE",
    "POSSIBLE PORT SCAN": "RECONNAISSANCE",

    "BRUTE FORCE": "CREDENTIAL_ATTACK",
    "SSH PATATOR": "CREDENTIAL_ATTACK",
    "FTP PATATOR": "CREDENTIAL_ATTACK",

    "SQL INJECTION": "APPLICATION_ATTACK",

    "WEB ATTACK – BRUTE FORCE":
        "APPLICATION_ATTACK",

    "WEB ATTACK - BRUTE FORCE":
        "APPLICATION_ATTACK",

    "WEB ATTACK – XSS":
        "APPLICATION_ATTACK",

    "WEB ATTACK - XSS":
        "APPLICATION_ATTACK",

    "DNS TUNNEL":
        "COMMAND_AND_CONTROL",

    "MALWARE": "MALWARE",

    "DDOS":
        "AVAILABILITY_ATTACK",

    "DOS GOLDENEYE":
        "AVAILABILITY_ATTACK",

    "DOS HULK":
        "AVAILABILITY_ATTACK",

    "DOS SLOWHTTPTEST":
        "AVAILABILITY_ATTACK",

    "DOS SLOWLORIS":
        "AVAILABILITY_ATTACK",
}


# ============================================================
# DATABASE INITIALIZATION
# ============================================================

def initialize_correlation_table():

    connection = get_connection()

    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS attack_correlations (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            correlation_id TEXT UNIQUE NOT NULL,

            source_ip TEXT NOT NULL,

            first_seen TEXT NOT NULL,

            last_seen TEXT NOT NULL,

            event_count INTEGER DEFAULT 0,

            distinct_attack_count INTEGER DEFAULT 0,

            distinct_stage_count INTEGER DEFAULT 0,

            related_attack_types TEXT DEFAULT '[]',

            attack_stages TEXT DEFAULT '[]',

            related_incident_ids TEXT DEFAULT '[]',

            attack_chain TEXT DEFAULT '[]'

        )
    """)

    cursor.execute("""
        CREATE INDEX IF NOT EXISTS
        idx_attack_correlations_source
        ON attack_correlations(source_ip)
    """)

    cursor.execute("""
        CREATE INDEX IF NOT EXISTS
        idx_attack_correlations_last_seen
        ON attack_correlations(last_seen)
    """)

    connection.commit()

    connection.close()

    print("✅ Attack correlation database initialized")


# ============================================================
# DATABASE HELPERS
# ============================================================

def _serialize_list(value):

    try:
        return json.dumps(
            value if isinstance(value, list) else [],
            default=str
        )
    except Exception:
        return "[]"


def _deserialize_list(value):

    if not value:
        return []

    try:

        result = json.loads(value)

        if isinstance(result, list):
            return result

    except Exception:
        pass

    return []


def _persist_correlation(result):

    connection = get_connection()

    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO attack_correlations (
            correlation_id,
            source_ip,
            first_seen,
            last_seen,
            event_count,
            distinct_attack_count,
            distinct_stage_count,
            related_attack_types,
            attack_stages,
            related_incident_ids,
            attack_chain
        )

        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)

        ON CONFLICT(correlation_id)
        DO UPDATE SET

            source_ip = excluded.source_ip,

            first_seen = excluded.first_seen,

            last_seen = excluded.last_seen,

            event_count = excluded.event_count,

            distinct_attack_count =
                excluded.distinct_attack_count,

            distinct_stage_count =
                excluded.distinct_stage_count,

            related_attack_types =
                excluded.related_attack_types,

            attack_stages =
                excluded.attack_stages,

            related_incident_ids =
                excluded.related_incident_ids,

            attack_chain =
                excluded.attack_chain
    """, (

        result.get("correlation_id"),

        result.get("source_ip"),

        result.get("first_seen"),

        result.get("last_seen"),

        result.get("event_count", 0),

        result.get("distinct_attack_count", 0),

        result.get("distinct_stage_count", 0),

        _serialize_list(
            result.get("related_attack_types", [])
        ),

        _serialize_list(
            result.get("attack_stages", [])
        ),

        _serialize_list(
            result.get("related_incident_ids", [])
        ),

        _serialize_list(
            result.get("attack_chain", [])
        ),
    ))

    connection.commit()

    connection.close()


# ============================================================
# CORRELATOR
# ============================================================

class AttackCorrelator:

    def __init__(
        self,
        window_seconds: int =
            CORRELATION_WINDOW_SECONDS,

        max_events_per_source: int =
            MAX_EVENTS_PER_SOURCE,
    ):

        self.window = timedelta(
            seconds=window_seconds
        )

        self.max_events_per_source = (
            max_events_per_source
        )

        self.events_by_source = defaultdict(
            lambda: deque(
                maxlen=max_events_per_source
            )
        )

        self.correlation_ids = {}

        self.lock = RLock()

        initialize_correlation_table()

        self._load_persistent_state()


    # ========================================================
    # LOAD PERSISTENT STATE
    # ========================================================

    def _load_persistent_state(self):

        connection = get_connection()

        cursor = connection.cursor()

        try:

            cursor.execute("""
                SELECT
                    correlation_id,
                    source_ip,
                    first_seen,
                    last_seen,
                    event_count,
                    distinct_attack_count,
                    distinct_stage_count,
                    related_attack_types,
                    attack_stages,
                    related_incident_ids,
                    attack_chain

                FROM attack_correlations

                ORDER BY last_seen ASC
            """)

            rows = cursor.fetchall()

        except sqlite3.Error as error:

            print(
                f"⚠️ Correlation state load failed: {error}"
            )

            connection.close()

            return

        connection.close()

        now = datetime.now()

        cutoff = (
            now - self.window
        )

        loaded_sources = 0

        for row in rows:

            (
                correlation_id,
                source_ip,
                first_seen,
                last_seen,
                event_count,
                distinct_attack_count,
                distinct_stage_count,
                related_attack_types,
                attack_stages,
                related_incident_ids,
                attack_chain,
            ) = row

            if not source_ip:
                continue

            parsed_last_seen = (
                self._parse_time(last_seen)
            )

            if parsed_last_seen < cutoff:

                continue

            self.correlation_ids[
                source_ip
            ] = correlation_id

            chain = _deserialize_list(
                attack_chain
            )

            for item in chain:

                if not isinstance(item, dict):
                    continue

                event_time = self._parse_time(
                    item.get("time")
                )

                if event_time < cutoff:
                    continue

                stored_event = {

                    "time": event_time,

                    "attack":
                        self._normalize_attack(
                            item.get("attack")
                        ),

                    "stage":
                        str(
                            item.get("stage", "OTHER")
                        ),

                    "incident_id":
                        item.get("incident_id"),

                    "risk_score":
                        item.get(
                            "risk_score",
                            0
                        ),

                    "confidence":
                        item.get(
                            "confidence",
                            0
                        ),

                    "destination_ip":
                        item.get(
                            "destination_ip"
                        ),
                }

                self.events_by_source[
                    source_ip
                ].append(stored_event)

            if self.events_by_source[
                source_ip
            ]:

                loaded_sources += 1

        print(
            "💾 Persistent correlation state loaded: "
            f"{loaded_sources} source(s)"
        )


    # ========================================================
    # NORMALIZATION
    # ========================================================

    @staticmethod
    def _normalize_attack(
        attack: Any
    ) -> str:

        if attack is None:
            return ""

        return str(
            attack
        ).strip().upper()


    @staticmethod
    def _parse_time(
        value: Any
    ) -> datetime:

        if isinstance(
            value,
            datetime
        ):

            return value

        if value is None:
            return datetime.now()

        text = str(value).strip()

        formats = (

            "%Y-%m-%dT%H:%M:%S.%f",

            "%Y-%m-%dT%H:%M:%S",

            "%H:%M:%S",
        )

        for fmt in formats:

            try:

                parsed = datetime.strptime(
                    text,
                    fmt
                )

                if fmt == "%H:%M:%S":

                    now = datetime.now()

                    parsed = parsed.replace(

                        year=now.year,

                        month=now.month,

                        day=now.day,
                    )

                return parsed

            except ValueError:
                continue

        return datetime.now()


    @staticmethod
    def _is_benign(
        attack: str
    ) -> bool:

        return attack in {

            "",

            "BENIGN",

            "NORMAL",

            "NONE",

            "NO THREAT",
        }


    # ========================================================
    # CORRELATION ID
    # ========================================================

    def _get_or_create_correlation_id(
        self,
        source_ip: str
    ) -> str:

        correlation_id = (
            self.correlation_ids.get(
                source_ip
            )
        )

        if correlation_id:
            return correlation_id

        correlation_id = (
            "COR-"
            + uuid.uuid4().hex[:12].upper()
        )

        self.correlation_ids[
            source_ip
        ] = correlation_id

        return correlation_id


    # ========================================================
    # CLEANUP
    # ========================================================

    def _cleanup_source(
        self,
        source_ip: str,
        current_time: datetime
    ):

        events = (
            self.events_by_source[
                source_ip
            ]
        )

        cutoff = (
            current_time - self.window
        )

        while events and (
            events[0]["time"] < cutoff
        ):

            events.popleft()


    # ========================================================
    # STAGE EXTRACTION
    # ========================================================

    @staticmethod
    def _stage_for_attack(
        attack: str
    ) -> str:

        normalized = attack.upper()

        if normalized in ATTACK_STAGES:

            return ATTACK_STAGES[
                normalized
            ]

        if "PORT SCAN" in normalized:
            return "RECONNAISSANCE"

        if "BRUTE FORCE" in normalized:
            return "CREDENTIAL_ATTACK"

        if "SQL" in normalized:
            return "APPLICATION_ATTACK"

        if "XSS" in normalized:
            return "APPLICATION_ATTACK"

        if (
            "DNS" in normalized
            and "TUNNEL" in normalized
        ):

            return "COMMAND_AND_CONTROL"

        if "MALWARE" in normalized:
            return "MALWARE"

        if (
            "DDOS" in normalized
            or normalized.startswith("DOS ")
        ):

            return "AVAILABILITY_ATTACK"

        return "OTHER"


    # ========================================================
    # MAIN CORRELATION
    # ========================================================

    def correlate(
        self,
        event: Dict[str, Any]
    ) -> Dict[str, Any]:

        if not isinstance(
            event,
            dict
        ):

            return {
                "correlated": False,
                "reason": "Invalid event",
            }


        source_ip = (

            event.get("source_ip")

            or event.get("source")

            or event.get("ip")
        )


        attack = (

            event.get("attack")

            or event.get("ai_attack")

            or event.get("attack_type")

            or event.get("prediction")
        )


        attack = self._normalize_attack(
            attack
        )


        if not source_ip:

            return {
                "correlated": False,
                "reason": "Missing source IP",
            }


        if self._is_benign(
            attack
        ):

            return {
                "correlated": False,
                "reason": "Benign event",
            }


        event_time = self._parse_time(
            event.get("time")
        )

        stage = self._stage_for_attack(
            attack
        )


        with self.lock:

            self._cleanup_source(
                source_ip,
                event_time
            )


            stored_event = {

                "time": event_time,

                "attack": attack,

                "stage": stage,

                "incident_id":
                    event.get(
                        "incident_id"
                    ),

                "risk_score":
                    event.get(
                        "risk_score",
                        event.get(
                            "score",
                            0
                        )
                    ),

                "confidence":
                    event.get(
                        "ai_confidence",
                        event.get(
                            "confidence",
                            0
                        )
                    ),

                "destination_ip":
                    event.get(
                        "destination_ip",
                        event.get(
                            "destination"
                        )
                    ),
            }


            self.events_by_source[
                source_ip
            ].append(
                stored_event
            )


            related = list(
                self.events_by_source[
                    source_ip
                ]
            )


            attacks = []

            stages = []

            incident_ids = []


            for item in related:

                if (
                    item["attack"]
                    not in attacks
                ):

                    attacks.append(
                        item["attack"]
                    )


                if (
                    item["stage"]
                    not in stages
                ):

                    stages.append(
                        item["stage"]
                    )


                incident_id = (
                    item.get(
                        "incident_id"
                    )
                )


                if (
                    incident_id
                    and incident_id
                    not in incident_ids
                ):

                    incident_ids.append(
                        incident_id
                    )


            event_count = len(
                related
            )

            distinct_attack_count = len(
                attacks
            )

            distinct_stage_count = len(
                stages
            )


            correlated = (
                event_count
                >= MIN_CORRELATED_EVENTS
            )


            multi_stage = (
                distinct_stage_count >= 2
            )


            correlation_id = (
                self._get_or_create_correlation_id(
                    source_ip
                )
            )


            first_seen = (

                related[0]["time"]

                if related

                else event_time
            )


            last_seen = (

                related[-1]["time"]

                if related

                else event_time
            )


            attack_chain = []


            for item in related:

                chain_item = {

                    "time":
                        item[
                            "time"
                        ].isoformat(),

                    "attack":
                        item[
                            "attack"
                        ],

                    "stage":
                        item[
                            "stage"
                        ],
                }


                if item.get(
                    "incident_id"
                ):

                    chain_item[
                        "incident_id"
                    ] = item[
                        "incident_id"
                    ]


                if item.get(
                    "risk_score"
                ) is not None:

                    chain_item[
                        "risk_score"
                    ] = item[
                        "risk_score"
                    ]


                if item.get(
                    "confidence"
                ) is not None:

                    chain_item[
                        "confidence"
                    ] = item[
                        "confidence"
                    ]


                if item.get(
                    "destination_ip"
                ):

                    chain_item[
                        "destination_ip"
                    ] = item[
                        "destination_ip"
                    ]


                attack_chain.append(
                    chain_item
                )


            result = {

                "correlated":
                    correlated,

                "multi_stage":
                    multi_stage,

                "correlation_id":
                    correlation_id,

                "source_ip":
                    source_ip,

                "event_count":
                    event_count,

                "distinct_attack_count":
                    distinct_attack_count,

                "distinct_stage_count":
                    distinct_stage_count,

                "related_attack_types":
                    attacks,

                "attack_stages":
                    stages,

                "first_seen":
                    first_seen.isoformat(),

                "last_seen":
                    last_seen.isoformat(),

                "related_incident_ids":
                    incident_ids,

                "attack_chain":
                    attack_chain,
            }


            # =================================================
            # PERSIST CORRELATION
            # =================================================

            try:

                _persist_correlation(
                    result
                )

            except Exception as error:

                print(
                    "⚠️ Correlation persistence "
                    f"failed: {error}"
                )


            return result


# ============================================================
# GLOBAL CORRELATOR
# ============================================================

attack_correlator = AttackCorrelator()
