from datetime import datetime


def extract_features(flow):

    duration = (
        flow["last_seen"] - flow["start_time"]
    ).total_seconds()

    if duration <= 0:
        duration = 1

    return {

        "duration": duration,

        "packet_count": flow["packet_count"],

        "total_bytes": flow["total_bytes"],

        "avg_packet_size":
            flow["total_bytes"] /
            flow["packet_count"],

        "packets_per_second":
            flow["packet_count"] /
            duration
    }