def detect_ddos(features):

    if features["packets_per_second"] > 150:
        return True

    if features["packet_count"] > 500:
        return True

    return False