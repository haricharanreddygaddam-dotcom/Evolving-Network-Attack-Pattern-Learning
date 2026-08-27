from rules.sql_detector import detect_sql
from rules.ddos_detector import detect_ddos
from rules.portscan_detector import detect_port_scan
from rules.bruteforce_detector import detect_bruteforce
from rules.malware_detector import detect_malware
from rules.dns_detector import detect_dns_tunnel


def classify_attack(info, features):

    # Highest priority
    if detect_malware(info):
        return "Malware"

    if detect_dns_tunnel(info):
        return "DNS Tunnel"

    if detect_port_scan(features):
        return "Port Scan"

    if detect_bruteforce(features):
        return "Brute Force"

    if detect_ddos(features):
        return "DDoS"

    return "Normal"