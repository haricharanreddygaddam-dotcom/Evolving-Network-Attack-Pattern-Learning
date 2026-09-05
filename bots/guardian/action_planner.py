class ActionPlanner:

    def plan(self, dna):

        prediction = str(
            dna.prediction
        ).upper()

        # ==========================================
        # NORMAL / BENIGN TRAFFIC
        # ==========================================

        if prediction in (
            "BENIGN",
            "NORMAL"
        ):

            return {
                "action": "MONITOR",
                "reason": "Traffic appears normal"
            }

        # ==========================================
        # KNOWN THREAT / MALWARE
        # ==========================================

        if prediction in (
            "KNOWN THREAT ACTIVITY",
            "MALWARE"
        ):

            return {
                "action": "ISOLATE",
                "reason": "Known malicious source detected"
            }

        # ==========================================
        # DDOS
        # ==========================================

        if prediction in (
            "DDOS",
            "POSSIBLE DDOS ESCALATION"
        ):

            return {
                "action": "BLOCK",
                "reason": "Potential DDoS attack predicted"
            }

        # ==========================================
        # PORT SCAN
        # ==========================================

        if prediction in (
            "PORT SCAN",
            "POSSIBLE PORT SCAN"
        ):

            if dna.risk_score >= 50:

                return {
                    "action": "BLOCK",
                    "reason": "Confirmed reconnaissance activity with elevated risk"
                }

            return {
                "action": "LIMIT",
                "reason": "Potential reconnaissance activity"
            }

        # ==========================================
        # HIGH CONFIDENCE MALICIOUS PREDICTION
        # ==========================================

        if dna.confidence >= 90:

            return {
                "action": "QUARANTINE",
                "reason": "High-confidence malicious AI prediction"
            }

        # ==========================================
        # HIGH BEHAVIOURAL RISK
        # ==========================================

        if dna.risk_score >= 70:

            return {
                "action": "ALERT",
                "reason": "High behavioural risk"
            }

        # ==========================================
        # DEFAULT
        # ==========================================

        return {
            "action": "MONITOR",
            "reason": "Traffic requires continued observation"
        }