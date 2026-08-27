import time
import random
from datetime import datetime


class ThreatSimulator:

    def __init__(self):
        self.running = False

    def generate_ddos_event(self):
        """
        Generate a simulated DDoS flow.
        This does NOT send real network packets.
        """

        packet_count = random.randint(500, 1000)
        duration = random.uniform(1, 3)
        total_bytes = random.randint(
            500000,
            1500000
        )

        packet_sizes = [
            random.randint(500, 1500)
            for _ in range(packet_count)
        ]

        return {
            "start_time": datetime.now(),
            "last_seen": datetime.now(),

            "packet_count": packet_count,
            "total_bytes": total_bytes,

            "packet_sizes": packet_sizes,

            "fwd_packet_count": int(
                packet_count * 0.8
            ),

            "bwd_packet_count": int(
                packet_count * 0.2
            ),

            "fwd_bytes": int(
                total_bytes * 0.8
            ),

            "bwd_bytes": int(
                total_bytes * 0.2
            ),

            "dst_port": 80,

            "syn_count": random.randint(
                300,
                700
            ),

            "ack_count": random.randint(
                50,
                150
            ),

            "rst_count": random.randint(
                0,
                20
            ),

            "fin_count": 0,

            "psh_count": random.randint(
                0,
                20
            ),

            "urg_count": 0,

            "iat": [
                random.uniform(
                    0.001,
                    0.01
                )
                for _ in range(
                    min(packet_count, 100)
                )
            ],

            "fwd_iat": [],

            "bwd_iat": []
        }