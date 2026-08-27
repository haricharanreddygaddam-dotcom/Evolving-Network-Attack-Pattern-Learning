from datetime import datetime


class FeedbackEngine:

    def __init__(self):
        self.history = []

    def record(self, dna, response):

        feedback = {
            "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "ip": dna.ip,
            "prediction": dna.prediction,
            "confidence": dna.confidence,
            "risk_score": dna.risk_score,
            "action": response["action"],
            "reason": response["reason"]
        }

        self.history.append(feedback)

        print("\n========== FEEDBACK ENGINE ==========")
        print(f"Recorded Decision for {dna.ip}")
        print("=====================================")

    def get_history(self):
        return self.history

    def total_events(self):
        return len(self.history)