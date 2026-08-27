from datetime import datetime


class FirewallManager:

    def __init__(self):
        self.blocked_ips = set()

    def execute(self, response):

        action = response["action"]
        ip = response["ip"]

        if action in ["BLOCK", "ISOLATE", "QUARANTINE"]:
            self.blocked_ips.add(ip)

            print("\n========== FIREWALL ==========")
            print(f"Time      : {datetime.now().strftime('%H:%M:%S')}")
            print(f"Action    : {action}")
            print(f"Blocked IP: {ip}")
            print("==============================")

        return list(self.blocked_ips)

    def get_blocked_ips(self):
        return list(self.blocked_ips)

    def is_blocked(self, ip):
        return ip in self.blocked_ips