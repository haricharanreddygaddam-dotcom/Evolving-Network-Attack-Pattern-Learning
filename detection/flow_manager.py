from collections import defaultdict
from datetime import datetime


flows = defaultdict(lambda: {
    "src_ip": None,
    "dst_ip": None,
    "src_port": None,
    "dst_port": None,
    "transport": None,

    "start_time": None,
    "last_seen": None,

    "packet_count": 0,
    "total_bytes": 0,

    "fwd_packet_count": 0,
    "bwd_packet_count": 0,

    "fwd_bytes": 0,
    "bwd_bytes": 0,

    "packet_sizes": [],
    "timestamps": [],

    "syn_count": 0,
    "ack_count": 0,
    "rst_count": 0,
    "fin_count": 0,
    "psh_count": 0,
    "urg_count": 0,

    "fwd_packet_sizes": [],
    "bwd_packet_sizes": [],

    "iat": []
})


def update_flow(packet_info):

    # Flow is identified using both directions
    forward_key = (
        packet_info["src_ip"],
        packet_info["dst_ip"],
        packet_info["src_port"],
        packet_info["dst_port"],
        packet_info["transport"]
    )

    reverse_key = (
        packet_info["dst_ip"],
        packet_info["src_ip"],
        packet_info["dst_port"],
        packet_info["src_port"],
        packet_info["transport"]
    )

    # Use existing flow if reverse direction already exists
    if reverse_key in flows:
        key = reverse_key
        direction = "bwd"
    else:
        key = forward_key
        direction = "fwd"

    flow = flows[key]

    now = datetime.now()

    # Initialize flow
    if flow["start_time"] is None:

        flow["src_ip"] = packet_info["src_ip"]
        flow["dst_ip"] = packet_info["dst_ip"]
        flow["src_port"] = packet_info["src_port"]
        flow["dst_port"] = packet_info["dst_port"]
        flow["transport"] = packet_info["transport"]

        flow["start_time"] = now

    # Inter-arrival time
    if flow["last_seen"] is not None:

        iat = (now - flow["last_seen"]).total_seconds()

        if iat >= 0:
            flow["iat"].append(iat)

    flow["last_seen"] = now

    packet_size = packet_info["packet_size"]

    # General statistics
    flow["packet_count"] += 1
    flow["total_bytes"] += packet_size

    flow["packet_sizes"].append(packet_size)
    flow["timestamps"].append(now)

    # Direction statistics
    if direction == "fwd":

        flow["fwd_packet_count"] += 1
        flow["fwd_bytes"] += packet_size
        flow["fwd_packet_sizes"].append(packet_size)

    else:

        flow["bwd_packet_count"] += 1
        flow["bwd_bytes"] += packet_size
        flow["bwd_packet_sizes"].append(packet_size)

    # TCP flags
    flags = packet_info.get("flags", [])

    if "S" in flags:
        flow["syn_count"] += 1

    if "A" in flags:
        flow["ack_count"] += 1

    if "R" in flags:
        flow["rst_count"] += 1

    if "F" in flags:
        flow["fin_count"] += 1

    if "P" in flags:
        flow["psh_count"] += 1

    if "U" in flags:
        flow["urg_count"] += 1

    return key, flow