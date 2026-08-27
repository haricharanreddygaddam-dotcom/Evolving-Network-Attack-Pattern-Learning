def calculate_score(features):

    score = 0

    if features["packets_per_second"] > 100:
        score += 30

    if features["packet_count"] > 300:
        score += 30

    if features["avg_packet_size"] > 1200:
        score += 20

    if features["total_bytes"] > 100000:
        score += 20

    return score