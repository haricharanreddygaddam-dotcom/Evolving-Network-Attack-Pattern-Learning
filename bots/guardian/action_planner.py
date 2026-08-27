class ActionPlanner:

    def plan(self, dna):

        prediction = str(dna.prediction).upper()

        # ==========================================
        # NORMAL / BENIGN TRAFFIC
        # ==========================================

        if prediction in ("BENIGN", "NORMAL"):

            return {
                "action": "MONITOR",
                "reason": "Traffic appears normal"
            }

        # ==========================================
        # KNOWN THREAT
        # ==========================================

        if dna.prediction == "Known Threat Activity":

            return {
                "action": "ISOLATE",
                "reason": "Known malicious source detected"
            }

        # ==========================================
        # DDOS
        # ==========================================

        if dna.prediction == "Possible DDoS Escalation":

            return {
                "action": "BLOCK",
                "reason": "Potential DDoS attack predicted"
            }

        # ==========================================
        # PORT SCAN
        # ==========================================

        if dna.prediction == "Possible Port Scan":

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