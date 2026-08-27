def detect_port_scan(features):

    if features["packet_count"] > 80 and features["duration"] < 5:
        return True

    return False