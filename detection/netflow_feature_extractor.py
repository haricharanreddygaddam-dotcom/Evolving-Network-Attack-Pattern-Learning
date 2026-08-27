from statistics import mean, stdev


class NetFlowFeatureExtractor:

    def _mean(self, values):
        return mean(values) if values else 0.0

    def _std(self, values):
        return stdev(values) if len(values) > 1 else 0.0

    def _max(self, values):
        return max(values) if values else 0.0

    def _min(self, values):
        return min(values) if values else 0.0

    def extract(self, flow):

        # =========================================================
        # BASIC FLOW INFORMATION
        # =========================================================

        start_time = flow.get("start_time")
        last_seen = flow.get("last_seen")

        if start_time and last_seen:
            duration = (
                last_seen - start_time
            ).total_seconds()
        else:
            duration = 1.0

        if duration <= 0:
            duration = 1.0

        packet_count = flow.get("packet_count", 0)
        total_bytes = flow.get("total_bytes", 0)

        # =========================================================
        # PACKET COUNTS
        # =========================================================

        fwd_packets = flow.get(
            "fwd_packet_count",
            packet_count
        )

        bwd_packets = flow.get(
            "bwd_packet_count",
            0
        )

        # =========================================================
        # BYTE COUNTS
        # =========================================================

        fwd_bytes = flow.get(
            "fwd_bytes",
            total_bytes
        )

        bwd_bytes = flow.get(
            "bwd_bytes",
            0
        )

        # =========================================================
        # PACKET SIZE ARRAYS
        # =========================================================

        packet_sizes = flow.get(
            "packet_sizes",
            []
        )

        fwd_sizes = flow.get(
            "fwd_packet_sizes",
            []
        )

        bwd_sizes = flow.get(
            "bwd_packet_sizes",
            []
        )

        # Fallbacks if directional packet sizes are not available
        if not fwd_sizes:
            fwd_sizes = packet_sizes

        if not bwd_sizes:
            bwd_sizes = []

        # =========================================================
        # FORWARD PACKET STATISTICS
        # =========================================================

        fwd_max = self._max(fwd_sizes)
        fwd_min = self._min(fwd_sizes)
        fwd_mean = self._mean(fwd_sizes)
        fwd_std = self._std(fwd_sizes)

        # =========================================================
        # BACKWARD PACKET STATISTICS
        # =========================================================

        bwd_max = self._max(bwd_sizes)
        bwd_min = self._min(bwd_sizes)
        bwd_mean = self._mean(bwd_sizes)
        bwd_std = self._std(bwd_sizes)

        # =========================================================
        # ALL PACKET STATISTICS
        # =========================================================

        packet_mean = self._mean(packet_sizes)
        packet_max = self._max(packet_sizes)
        packet_min = self._min(packet_sizes)
        packet_std = self._std(packet_sizes)

        if packet_sizes:
            packet_variance = packet_std ** 2
        else:
            packet_variance = 0.0

        # =========================================================
        # INTER ARRIVAL TIMES
        # =========================================================

        iat = flow.get(
            "iat",
            []
        )

        fwd_iat = flow.get(
            "fwd_iat",
            []
        )

        bwd_iat = flow.get(
            "bwd_iat",
            []
        )

        flow_iat_mean = self._mean(iat)
        flow_iat_std = self._std(iat)
        flow_iat_max = self._max(iat)
        flow_iat_min = self._min(iat)

        fwd_iat_total = sum(fwd_iat) if fwd_iat else 0.0
        fwd_iat_mean = self._mean(fwd_iat)
        fwd_iat_std = self._std(fwd_iat)
        fwd_iat_max = self._max(fwd_iat)
        fwd_iat_min = self._min(fwd_iat)

        bwd_iat_total = sum(bwd_iat) if bwd_iat else 0.0
        bwd_iat_mean = self._mean(bwd_iat)
        bwd_iat_std = self._std(bwd_iat)
        bwd_iat_max = self._max(bwd_iat)
        bwd_iat_min = self._min(bwd_iat)

        # =========================================================
        # PACKETS PER SECOND
        # =========================================================

        flow_bytes_per_second = (
            total_bytes / duration
        )

        flow_packets_per_second = (
            packet_count / duration
        )

        fwd_packets_per_second = (
            fwd_packets / duration
        )

        bwd_packets_per_second = (
            bwd_packets / duration
        )

        # =========================================================
        # TCP FLAGS
        # =========================================================

        syn_count = flow.get("syn_count", 0)
        ack_count = flow.get("ack_count", 0)
        rst_count = flow.get("rst_count", 0)
        fin_count = flow.get("fin_count", 0)
        psh_count = flow.get("psh_count", 0)
        urg_count = flow.get("urg_count", 0)

        cwe_count = flow.get("cwe_count", 0)
        ece_count = flow.get("ece_count", 0)

        fwd_psh = flow.get("fwd_psh_count", 0)
        bwd_psh = flow.get("bwd_psh_count", 0)

        fwd_urg = flow.get("fwd_urg_count", 0)
        bwd_urg = flow.get("bwd_urg_count", 0)

        # =========================================================
        # HEADER LENGTH
        # =========================================================

        fwd_header_length = flow.get(
            "fwd_header_length",
            0
        )

        bwd_header_length = flow.get(
            "bwd_header_length",
            0
        )

        # =========================================================
        # PORT
        # =========================================================

        destination_port = flow.get(
            "dst_port",
            flow.get(
                "destination_port",
                0
            )
        )

        # =========================================================
        # RATIOS
        # =========================================================

        down_up_ratio = (
            bwd_packets / fwd_packets
            if fwd_packets > 0
            else 0.0
        )

        # =========================================================
        # ACTIVE / IDLE
        # =========================================================

        active_mean = flow.get(
            "active_mean",
            duration
        )

        active_std = flow.get(
            "active_std",
            0.0
        )

        active_max = flow.get(
            "active_max",
            duration
        )

        active_min = flow.get(
            "active_min",
            0.0
        )

        idle_mean = flow.get(
            "idle_mean",
            0.0
        )

        idle_std = flow.get(
            "idle_std",
            0.0
        )

        idle_max = flow.get(
            "idle_max",
            0.0
        )

        idle_min = flow.get(
            "idle_min",
            0.0
        )

        # =========================================================
        # WINDOW / SEGMENT INFORMATION
        # =========================================================

        init_win_forward = flow.get(
            "init_win_bytes_forward",
            0
        )

        init_win_backward = flow.get(
            "init_win_bytes_backward",
            0
        )

        act_data_pkt_fwd = flow.get(
            "act_data_pkt_fwd",
            fwd_packets
        )

        min_seg_size_forward = flow.get(
            "min_seg_size_forward",
            0
        )

        # =========================================================
        # BULK FEATURES
        # =========================================================

        fwd_avg_bytes_bulk = flow.get(
            "fwd_avg_bytes_bulk",
            0
        )

        fwd_avg_packets_bulk = flow.get(
            "fwd_avg_packets_bulk",
            0
        )

        fwd_avg_bulk_rate = flow.get(
            "fwd_avg_bulk_rate",
            0
        )

        bwd_avg_bytes_bulk = flow.get(
            "bwd_avg_bytes_bulk",
            0
        )

        bwd_avg_packets_bulk = flow.get(
            "bwd_avg_packets_bulk",
            0
        )

        bwd_avg_bulk_rate = flow.get(
            "bwd_avg_bulk_rate",
            0
        )

        # =========================================================
        # SUBFLOW FEATURES
        # =========================================================

        subflow_fwd_packets = flow.get(
            "subflow_fwd_packets",
            fwd_packets
        )

        subflow_fwd_bytes = flow.get(
            "subflow_fwd_bytes",
            fwd_bytes
        )

        subflow_bwd_packets = flow.get(
            "subflow_bwd_packets",
            bwd_packets
        )

        subflow_bwd_bytes = flow.get(
            "subflow_bwd_bytes",
            bwd_bytes
        )

        # =========================================================
        # SEGMENT SIZE
        # =========================================================

        avg_fwd_segment_size = (
            fwd_bytes / fwd_packets
            if fwd_packets > 0
            else 0.0
        )

        avg_bwd_segment_size = (
            bwd_bytes / bwd_packets
            if bwd_packets > 0
            else 0.0
        )

        # =========================================================
        # FEATURES — EXACT MODEL SCHEMA
        # =========================================================

        features = {

            "Destination Port":
                destination_port,

            "Flow Duration":
                duration,

            "Total Fwd Packets":
                fwd_packets,

            "Total Backward Packets":
                bwd_packets,

            "Total Length of Fwd Packets":
                fwd_bytes,

            "Total Length of Bwd Packets":
                bwd_bytes,

            "Fwd Packet Length Max":
                fwd_max,

            "Fwd Packet Length Min":
                fwd_min,

            "Fwd Packet Length Mean":
                fwd_mean,

            "Fwd Packet Length Std":
                fwd_std,

            "Bwd Packet Length Max":
                bwd_max,

            "Bwd Packet Length Min":
                bwd_min,

            "Bwd Packet Length Mean":
                bwd_mean,

            "Bwd Packet Length Std":
                bwd_std,

            "Flow Bytes/s":
                flow_bytes_per_second,

            "Flow Packets/s":
                flow_packets_per_second,

            "Flow IAT Mean":
                flow_iat_mean,

            "Flow IAT Std":
                flow_iat_std,

            "Flow IAT Max":
                flow_iat_max,

            "Flow IAT Min":
                flow_iat_min,

            "Fwd IAT Total":
                fwd_iat_total,

            "Fwd IAT Mean":
                fwd_iat_mean,

            "Fwd IAT Std":
                fwd_iat_std,

            "Fwd IAT Max":
                fwd_iat_max,

            "Fwd IAT Min":
                fwd_iat_min,

            "Bwd IAT Total":
                bwd_iat_total,

            "Bwd IAT Mean":
                bwd_iat_mean,

            "Bwd IAT Std":
                bwd_iat_std,

            "Bwd IAT Max":
                bwd_iat_max,

            "Bwd IAT Min":
                bwd_iat_min,

            "Fwd PSH Flags":
                fwd_psh,

            "Bwd PSH Flags":
                bwd_psh,

            "Fwd URG Flags":
                fwd_urg,

            "Bwd URG Flags":
                bwd_urg,

            "Fwd Header Length":
                fwd_header_length,

            "Bwd Header Length":
                bwd_header_length,

            "Fwd Packets/s":
                fwd_packets_per_second,

            "Bwd Packets/s":
                bwd_packets_per_second,

            "Min Packet Length":
                packet_min,

            "Max Packet Length":
                packet_max,

            "Packet Length Mean":
                packet_mean,

            "Packet Length Std":
                packet_std,

            "Packet Length Variance":
                packet_variance,

            "FIN Flag Count":
                fin_count,

            "SYN Flag Count":
                syn_count,

            "RST Flag Count":
                rst_count,

            "PSH Flag Count":
                psh_count,

            "ACK Flag Count":
                ack_count,

            "URG Flag Count":
                urg_count,

            "CWE Flag Count":
                cwe_count,

            "ECE Flag Count":
                ece_count,

            "Down/Up Ratio":
                down_up_ratio,

            "Average Packet Size":
                packet_mean,

            "Avg Fwd Segment Size":
                avg_fwd_segment_size,

            "Avg Bwd Segment Size":
                avg_bwd_segment_size,

            "Fwd Header Length.1":
                fwd_header_length,

            "Fwd Avg Bytes/Bulk":
                fwd_avg_bytes_bulk,

            "Fwd Avg Packets/Bulk":
                fwd_avg_packets_bulk,

            "Fwd Avg Bulk Rate":
                fwd_avg_bulk_rate,

            "Bwd Avg Bytes/Bulk":
                bwd_avg_bytes_bulk,

            "Bwd Avg Packets/Bulk":
                bwd_avg_packets_bulk,

            "Bwd Avg Bulk Rate":
                bwd_avg_bulk_rate,

            "Subflow Fwd Packets":
                subflow_fwd_packets,

            "Subflow Fwd Bytes":
                subflow_fwd_bytes,

            "Subflow Bwd Packets":
                subflow_bwd_packets,

            "Subflow Bwd Bytes":
                subflow_bwd_bytes,

            "Init_Win_bytes_forward":
                init_win_forward,

            "Init_Win_bytes_backward":
                init_win_backward,

            "act_data_pkt_fwd":
                act_data_pkt_fwd,

            "min_seg_size_forward":
                min_seg_size_forward,

            "Active Mean":
                active_mean,

            "Active Std":
                active_std,

            "Active Max":
                active_max,

            "Active Min":
                active_min,

            "Idle Mean":
                idle_mean,

            "Idle Std":
                idle_std,

            "Idle Max":
                idle_max,

            "Idle Min":
                idle_min
        }

        return features