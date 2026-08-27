import csv
import os

DATASET_FILE = "database/network_dataset.csv"


class OnlineDataset:

    def __init__(self):

        os.makedirs("database", exist_ok=True)

        if not os.path.exists(DATASET_FILE):

            with open(DATASET_FILE, "w", newline="") as file:

                writer = csv.writer(file)

                writer.writerow([
                    "duration",
                    "packet_count",
                    "total_bytes",
                    "avg_packet_size",
                    "packets_per_second",
                    "label"
                ])

    def append(self, features, label):

        with open(DATASET_FILE, "a", newline="") as file:

            writer = csv.writer(file)

            writer.writerow([
                features["duration"],
                features["packet_count"],
                features["total_bytes"],
                features["avg_packet_size"],
                features["packets_per_second"],
                label
            ])

    def size(self):

        with open(DATASET_FILE, "r") as file:
            return max(sum(1 for _ in file) - 1, 0)


dataset = OnlineDataset()