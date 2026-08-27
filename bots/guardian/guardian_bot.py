from datetime import datetime

from .action_planner import ActionPlanner
from .firewall_manager import FirewallManager
from .feedback_engine import FeedbackEngine

class GuardianBot:

    def __init__(self):

        self.planner = ActionPlanner()
        self.firewall = FirewallManager()
        self.feedback = FeedbackEngine()

    def respond(self, dna):

        decision = self.planner.plan(dna)

        response = {
    "time": datetime.now().strftime("%H:%M:%S"),
    "ip": dna.ip,
    "attack": dna.prediction,
    "prediction": dna.prediction,
    "confidence": dna.confidence,
    "risk_score": dna.risk_score,
    "score": dna.risk_score,
    "action": decision["action"],
    "reason": decision["reason"]
}

        # Execute firewall action
        self.firewall.execute(response)

        self.feedback.record(dna, response)

        return response