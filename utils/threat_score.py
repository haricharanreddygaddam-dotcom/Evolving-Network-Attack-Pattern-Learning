# ============================================================
# AI NETWORK DEFENCE
# EVIDENCE-BASED THREAT RISK ENGINE
# ============================================================


# ============================================================
# SAFE HELPERS
# ============================================================

def _number(value, default=0.0):

    try:
        if value is None:
            return default

        return float(value)

    except (TypeError, ValueError):

        return default


def _integer(value, default=0):

    try:
        if value is None:
            return default

        return int(float(value))

    except (TypeError, ValueError):

        return default


def _confidence(value):

    value = _number(
        value,
        0
    )

    # Convert 0.0-1.0 to 0-100
    if 0 <= value <= 1:
        value *= 100

    return max(
        0,
        min(
            100,
            value
        )
    )


def _is_benign(attack):

    return str(
        attack or ""
    ).strip().upper() in (
        "",
        "BENIGN",
        "NORMAL",
        "NONE",
        "NO THREAT",
        "SAFE"
    )


# ============================================================
# ATTACK SEVERITY
# ============================================================

ATTACK_SEVERITY = {

    "BRUTE FORCE": 55,
    "BRUTE_FORCE": 55,

    "DDOS": 80,
    "DOS": 75,

    "PORT SCAN": 50,
    "PORT_SCAN": 50,

    "SQL INJECTION": 85,
    "SQL_INJECTION": 85,

    "COMMAND INJECTION": 90,
    "COMMAND_INJECTION": 90,

    "XSS": 70,

    "DNS TUNNEL": 70,
    "DNS_TUNNEL": 70,

    "BOTNET": 85,

    "MALWARE": 90,

    "RANSOMWARE": 100,

    "SUSPICIOUS": 35
}


# ============================================================
# MAIN RISK CALCULATOR
# ============================================================

def calculate_score(
    features,
    attack=None,
    confidence=0
):

    if not isinstance(
        features,
        dict
    ):
        return 0


    attack_name = str(
        attack or ""
    ).strip().upper()


    confidence = _confidence(
        confidence
    )


    # ========================================================
    # BASIC TRAFFIC FEATURES
    # ========================================================

    packet_count = _integer(
        features.get(
            "packet_count",
            features.get(
                "Total Packets",
                0
            )
        )
    )


    packets_per_second = _number(
        features.get(
            "packets_per_second",
            features.get(
                "Flow Packets/s",
                0
            )
        )
    )


    bytes_per_second = _number(
        features.get(
            "bytes_per_second",
            features.get(
                "Flow Bytes/s",
                0
            )
        )
    )


    avg_packet_size = _number(
        features.get(
            "avg_packet_size",
            features.get(
                "Average Packet Size",
                0
            )
        )
    )


    # ========================================================
    # FLOW FEATURES
    # ========================================================

    unique_ports = _integer(
        features.get(
            "scan_unique_ports",
            features.get(
                "Unique Destination Ports",
                0
            )
        )
    )


    scan_attempts = _integer(
        features.get(
            "scan_attempts",
            features.get(
                "Scan Attempts",
                0
            )
        )
    )


    syn_count = _integer(
        features.get(
            "scan_syn_count",
            features.get(
                "SYN Flag Count",
                0
            )
        )
    )


    ack_count = _integer(
        features.get(
            "ACK Flag Count",
                0
        )
    )


    fwd_packets = _integer(
        features.get(
            "Total Fwd Packets",
            0
        )
    )


    bwd_packets = _integer(
        features.get(
            "Total Backward Packets",
            0
        )
    )


    # ========================================================
    # TOKEN VIOLATIONS
    # ========================================================

    packet_token_exceeded = bool(
        features.get(
            "packet_token_exceeded",
            features.get(
                "Packet Token Exceeded",
                False
            )
        )
    )


    byte_token_exceeded = bool(
        features.get(
            "byte_token_exceeded",
            features.get(
                "Byte Token Exceeded",
                False
            )
        )
    )


    # ========================================================
    # NORMAL TRAFFIC
    # ========================================================

    if _is_benign(
        attack_name
    ):

        normal_score = 0


        # ----------------------------------------------------
        # Mild traffic rate
        # ----------------------------------------------------

        if packets_per_second >= 100:
            normal_score += 12

        elif packets_per_second >= 50:
            normal_score += 8

        elif packets_per_second >= 20:
            normal_score += 4

        elif packets_per_second >= 10:
            normal_score += 1


        # ----------------------------------------------------
        # Packet volume
        # ----------------------------------------------------

        if packet_count >= 1000:
            normal_score += 8

        elif packet_count >= 500:
            normal_score += 5

        elif packet_count >= 250:
            normal_score += 3

        elif packet_count >= 100:
            normal_score += 1


        # ----------------------------------------------------
        # Byte rate
        # ----------------------------------------------------

        if bytes_per_second >= 5_000_000:
            normal_score += 8

        elif bytes_per_second >= 1_000_000:
            normal_score += 5

        elif bytes_per_second >= 250_000:
            normal_score += 3

        elif bytes_per_second >= 100_000:
            normal_score += 1


        # ----------------------------------------------------
        # Port diversity
        #
        # Multiple destination ports are suspicious even
        # when classifier has not yet confirmed a scan.
        # ----------------------------------------------------

        if unique_ports >= 50:
            normal_score += 12

        elif unique_ports >= 25:
            normal_score += 9

        elif unique_ports >= 15:
            normal_score += 6

        elif unique_ports >= 10:
            normal_score += 4

        elif unique_ports >= 5:
            normal_score += 2


        # ----------------------------------------------------
        # SYN behavior
        # ----------------------------------------------------

        if syn_count >= 100:
            normal_score += 12

        elif syn_count >= 50:
            normal_score += 9

        elif syn_count >= 25:
            normal_score += 6

        elif syn_count >= 10:
            normal_score += 3

        elif syn_count >= 5:
            normal_score += 1


        # ----------------------------------------------------
        # Token violations
        # ----------------------------------------------------

        if packet_token_exceeded:
            normal_score += 5

        if byte_token_exceeded:
            normal_score += 5


        # ----------------------------------------------------
        # Very small ordinary flows
        # ----------------------------------------------------

        if (
            packet_count <= 3
            and packets_per_second < 20
            and unique_ports <= 1
            and syn_count <= 1
            and not packet_token_exceeded
            and not byte_token_exceeded
        ):

            normal_score = min(
                normal_score,
                5
            )


        return round(
            max(
                0,
                min(
                    100,
                    normal_score
                )
            ),
            2
        )


    # ========================================================
    # ATTACK-SPECIFIC RISK
    # ========================================================

    attack_score = 0


    # ========================================================
    # 1. BRUTE FORCE
    # ========================================================

    if attack_name in (
        "BRUTE FORCE",
        "BRUTE_FORCE"
    ):

        evidence = 0


        # ----------------------------------------------------
        # IMPORTANT:
        # Scan attempts are NOT brute-force evidence.
        # ----------------------------------------------------


        # Repeated packets
        if packet_count >= 100:
            evidence += 15

        elif packet_count >= 50:
            evidence += 10

        elif packet_count >= 25:
            evidence += 6

        elif packet_count >= 20:
            evidence += 3


        # Bidirectional authentication-style exchange
        if (
            fwd_packets >= 8
            and bwd_packets >= 5
        ):

            evidence += 15

        elif (
            fwd_packets >= 5
            and bwd_packets >= 3
        ):

            evidence += 8


        # SYN activity
        if syn_count >= 10:
            evidence += 10

        elif syn_count >= 5:
            evidence += 6

        elif syn_count >= 3:
            evidence += 3


        # ACK responses
        if ack_count >= 10:
            evidence += 8

        elif ack_count >= 5:
            evidence += 5

        elif ack_count >= 3:
            evidence += 2


        evidence = min(
            evidence,
            50
        )


        # ----------------------------------------------------
        # AI confidence
        # ----------------------------------------------------

        confidence_component = (
            confidence / 100
        ) * 30


        attack_score = (
            evidence
            + confidence_component
        )


        # Prevent weak evidence from becoming high risk
        if evidence < 8:

            attack_score = min(
                attack_score,
                35
            )


    # ========================================================
    # 2. DDOS / DOS
    # ========================================================

    elif attack_name in (
        "DDOS",
        "DOS"
    ):

        evidence = 0


        # Packet rate
        if packets_per_second >= 1000:
            evidence += 35

        elif packets_per_second >= 500:
            evidence += 30

        elif packets_per_second >= 250:
            evidence += 24

        elif packets_per_second >= 150:
            evidence += 18

        elif packets_per_second >= 100:
            evidence += 12

        elif packets_per_second >= 50:
            evidence += 6


        # Packet volume
        if packet_count >= 2000:
            evidence += 15

        elif packet_count >= 1000:
            evidence += 12

        elif packet_count >= 500:
            evidence += 8

        elif packet_count >= 250:
            evidence += 5


        # Byte rate
        if bytes_per_second >= 10_000_000:
            evidence += 10

        elif bytes_per_second >= 5_000_000:
            evidence += 8

        elif bytes_per_second >= 1_000_000:
            evidence += 5


        # SYN flood behavior
        if syn_count >= 100:
            evidence += 12

        elif syn_count >= 50:
            evidence += 9

        elif syn_count >= 25:
            evidence += 6


        # Token exhaustion
        if packet_token_exceeded:
            evidence += 5

        if byte_token_exceeded:
            evidence += 5


        evidence = min(
            evidence,
            75
        )


        confidence_component = (
            confidence / 100
        ) * 25


        attack_score = (
            evidence
            + confidence_component
        )


        # Weak DDoS evidence should not produce 90+
        if evidence < 15:

            attack_score = min(
                attack_score,
                45
            )


    # ========================================================
    # 3. PORT SCAN
    # ========================================================

    elif attack_name in (
        "PORT SCAN",
        "PORT_SCAN"
    ):

        evidence = 0


        # Unique ports are the strongest signal
        if unique_ports >= 100:
            evidence += 40

        elif unique_ports >= 50:
            evidence += 35

        elif unique_ports >= 25:
            evidence += 28

        elif unique_ports >= 15:
            evidence += 22

        elif unique_ports >= 10:
            evidence += 16

        elif unique_ports >= 5:
            evidence += 10


        # Scan attempts
        if scan_attempts >= 100:
            evidence += 15

        elif scan_attempts >= 50:
            evidence += 12

        elif scan_attempts >= 20:
            evidence += 8

        elif scan_attempts >= 10:
            evidence += 4


        # SYN scans
        if syn_count >= 25:
            evidence += 10

        elif syn_count >= 10:
            evidence += 7

        elif syn_count >= 5:
            evidence += 4


        evidence = min(
            evidence,
            65
        )


        confidence_component = (
            confidence / 100
        ) * 25


        attack_score = (
            evidence
            + confidence_component
        )


        if evidence < 8:

            attack_score = min(
                attack_score,
                35
            )


    # ========================================================
    # 4. OTHER ATTACKS
    # ========================================================

    else:

        severity = ATTACK_SEVERITY.get(
            attack_name,
            40
        )


        # Confidence-weighted severity
        confidence_factor = (
            confidence / 100
        )


        attack_score = (
            severity
            * confidence_factor
        )


        # Confirmed attack with very high confidence
        # should retain meaningful risk.
        if confidence >= 90:

            attack_score = max(
                attack_score,
                severity * 0.85
            )


    # ========================================================
    # FINAL BEHAVIORAL CONTRIBUTION FOR ATTACKS
    # ========================================================

    behavioural_score = 0


    # Small contribution only.
    # Attack-specific evidence is the dominant component.

    if packets_per_second >= 1000:
        behavioural_score += 8

    elif packets_per_second >= 500:
        behavioural_score += 6

    elif packets_per_second >= 250:
        behavioural_score += 4

    elif packets_per_second >= 100:
        behavioural_score += 2


    if packet_token_exceeded:
        behavioural_score += 3


    if byte_token_exceeded:
        behavioural_score += 3


    # ========================================================
    # FINAL SCORE
    # ========================================================

    final_score = (
        attack_score
        + behavioural_score
    )


    # ========================================================
    # BOUND SCORE
    # ========================================================

    final_score = max(
        0,
        min(
            100,
            final_score
        )
    )


    return round(
        final_score,
        2
    )