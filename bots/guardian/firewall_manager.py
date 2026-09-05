from datetime import datetime
import ipaddress
import subprocess


class FirewallManager:

    PF_ANCHOR = "cyber-ai"
    PF_TABLE = "cyber_ai_blocked"

    ACTIVE_ACTIONS = {
        "BLOCK",
        "ISOLATE",
        "QUARANTINE",
    }

    def __init__(self):
        # Local cache of IPs successfully verified in PF.
        self.blocked_ips = set()

    # ==========================================================
    # IP VALIDATION
    # ==========================================================

    @staticmethod
    def _validate_ip(ip):
        try:
            ipaddress.ip_address(str(ip))
            return True
        except (ValueError, TypeError):
            return False

    # ==========================================================
    # PF COMMAND
    # ==========================================================

    def _run_pfctl(self, *arguments):

        command = [
            "sudo",
            "/sbin/pfctl",
            *arguments,
        ]

        try:

            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )

            return (
                result.returncode == 0,
                result.stdout.strip(),
                result.stderr.strip(),
            )

        except subprocess.TimeoutExpired:

            return (
                False,
                "",
                "pfctl command timed out",
            )

        except Exception as error:

            return (
                False,
                "",
                str(error),
            )

    # ==========================================================
    # ADD IP TO PF TABLE
    # ==========================================================

    def _add_to_pf(self, ip):

        success, stdout, stderr = self._run_pfctl(
            "-a",
            self.PF_ANCHOR,
            "-t",
            self.PF_TABLE,
            "-T",
            "add",
            ip,
        )

        if not success:

            print("\n========== FIREWALL ERROR ==========")
            print(f"IP        : {ip}")
            print("Operation : ADD")
            print(f"Error     : {stderr or stdout}")
            print("====================================")

            return False

        return self._verify_pf_block(ip)

    # ==========================================================
    # VERIFY IP IS ACTUALLY IN PF TABLE
    # ==========================================================

    def _verify_pf_block(self, ip):

        success, stdout, stderr = self._run_pfctl(
            "-a",
            self.PF_ANCHOR,
            "-t",
            self.PF_TABLE,
            "-T",
            "show",
        )

        if not success:

            print("\n========== FIREWALL VERIFY ERROR ==========")
            print(f"IP    : {ip}")
            print(f"Error : {stderr or stdout}")
            print("===========================================")

            return False

        blocked = any(
            line.strip() == ip
            for line in stdout.splitlines()
        )

        if blocked:

            self.blocked_ips.add(ip)

        return blocked

    # ==========================================================
    # REMOVE IP FROM PF TABLE
    # ==========================================================

    def unblock_ip(self, ip):

        if not self._validate_ip(ip):

            print(
                f"⚠️ Firewall: invalid IP: {ip}"
            )

            return False

        success, stdout, stderr = self._run_pfctl(
            "-a",
            self.PF_ANCHOR,
            "-t",
            self.PF_TABLE,
            "-T",
            "delete",
            ip,
        )

        if not success:

            print("\n========== FIREWALL ERROR ==========")
            print(f"IP        : {ip}")
            print("Operation : DELETE")
            print(f"Error     : {stderr or stdout}")
            print("====================================")

            return False

        still_blocked = self._verify_pf_block(ip)

        if still_blocked:

            return False

        self.blocked_ips.discard(ip)

        print("\n========== FIREWALL ==========")
        print(
            f"Time      : "
            f"{datetime.now().strftime('%H:%M:%S')}"
        )
        print("Action    : UNBLOCK")
        print(f"IP        : {ip}")
        print("PF Status : REMOVED")
        print("==============================")

        return True

    # ==========================================================
    # EXECUTE GUARDIAN ACTION
    # ==========================================================

    def execute(self, response):

        action = str(
            response.get("action", "MONITOR")
        ).upper()

        ip = response.get("ip")

        # ------------------------------------------------------
        # Non-blocking Guardian actions
        # ------------------------------------------------------

        if action not in self.ACTIVE_ACTIONS:

            return {
                "action": action,
                "ip": ip,
                "enforced": False,
                "status": "NOT_BLOCKED",
            }

        # ------------------------------------------------------
        # Validate IP
        # ------------------------------------------------------

        if not self._validate_ip(ip):

            print("\n========== FIREWALL ERROR ==========")
            print(f"Action    : {action}")
            print(f"IP        : {ip}")
            print("Error     : Invalid IP address")
            print("====================================")

            return {
                "action": action,
                "ip": ip,
                "enforced": False,
                "status": "FAILED",
            }

        # ------------------------------------------------------
        # Apply PF block
        # ------------------------------------------------------

        enforced = self._add_to_pf(ip)

        if enforced:

            print("\n========== FIREWALL ==========")
            print(
                f"Time      : "
                f"{datetime.now().strftime('%H:%M:%S')}"
            )
            print(f"Action    : {action}")
            print(f"Blocked IP: {ip}")
            print("PF Status : ENFORCED")
            print("==============================")

            return {
                "action": action,
                "ip": ip,
                "enforced": True,
                "status": "BLOCKED",
            }

        # ------------------------------------------------------
        # PF operation failed
        # ------------------------------------------------------

        print("\n========== FIREWALL ==========")
        print(f"Action    : {action}")
        print(f"IP        : {ip}")
        print("PF Status : FAILED")
        print("==============================")

        return {
            "action": action,
            "ip": ip,
            "enforced": False,
            "status": "FAILED",
        }

    # ==========================================================
    # QUERY METHODS
    # ==========================================================

    def get_blocked_ips(self):

        # Refresh local cache from actual PF state.

        success, stdout, stderr = self._run_pfctl(
            "-a",
            self.PF_ANCHOR,
            "-t",
            self.PF_TABLE,
            "-T",
            "show",
        )

        if not success:

            return list(self.blocked_ips)

        actual_ips = {
            line.strip()
            for line in stdout.splitlines()
            if self._validate_ip(line.strip())
        }

        self.blocked_ips = actual_ips

        return list(self.blocked_ips)

    def is_blocked(self, ip):

        if not self._validate_ip(ip):

            return False

        return self._verify_pf_block(ip)
