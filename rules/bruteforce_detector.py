def detect_bruteforce(features):

    if features["packet_count"] > 15 and features["duration"] < 60:
        return True

    return False