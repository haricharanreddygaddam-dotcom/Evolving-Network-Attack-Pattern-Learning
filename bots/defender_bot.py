from datetime import datetime


class DefenderBot:

    def __init__(self):
        self.blocked_ips = set()

    def respond(self, info, attack, score):

        action = "MONITOR"

        if score >= 80:
            action = "BLOCK"

            self.blocked_ips.add(info["src_ip"])

        elif score >= 50:
            action = "ALERT"

        return {

            "time": datetime.now().strftime("%H:%M:%S"),

            "ip": info["src_ip"],

            "attack": attack,

            "score": score,

            "action": action

        }