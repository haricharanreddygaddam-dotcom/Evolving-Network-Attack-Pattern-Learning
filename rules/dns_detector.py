def detect_dns_tunnel(info):

    if info["dst_port"] == 53 and info["packet_size"] > 200:
        return True

    return False