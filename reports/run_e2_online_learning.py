import os
import glob
import json
import time
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np
import pandas as pd

from learning.online_trainer import OnlineTrainer


DATASET_DIR = "datasets"
OUTPUT_DIR = "reports"

RANDOM_STATE = 42
STREAM_SIZE = 50000

CHECKPOINTS = [
    100,
    500,
    1000,
    2500,
    5000,
    10000,
    25000,
    50000,
]

os.makedirs(OUTPUT_DIR, exist_ok=True)


def load_configuration():
    import joblib

    feature_columns = joblib.load(
        "models/feature_columns.pkl"
    )

    encoder = joblib.load(
        "models/label_encoder.pkl"
    )

    return feature_columns, encoder


def load_stream(feature_columns, encoder):
    """
    Load supported CIC-IDS2017 samples and construct
    a reproducible online-learning stream.

    The original dataframe indices are preserved while
    selecting samples so that the optional fill stage
    cannot accidentally re-select already sampled rows.
    """

    allowed_labels = set(
        str(x).strip()
        for x in encoder.classes_
    )

    required = list(feature_columns) + ["Label"]

    parts = []

    print("\n========== BUILDING E2 STREAM ==========")

    for file in sorted(
        glob.glob(
            os.path.join(
                DATASET_DIR,
                "*.csv"
            )
        )
    ):

        print(
            f"Loading: {os.path.basename(file)}"
        )

        df = pd.read_csv(
            file,
            usecols=lambda c:
                c.strip() in required
        )

        df.columns = df.columns.str.strip()

        df = df.dropna(
            subset=["Label"]
        )

        df["Label"] = (
            df["Label"]
            .astype(str)
            .str.strip()
        )

        # Keep only classes supported by the model.
        df = df[
            df["Label"].isin(
                allowed_labels
            )
        ].copy()

        for column in feature_columns:
            df[column] = pd.to_numeric(
                df[column],
                errors="coerce"
            )

        df[feature_columns] = (
            df[feature_columns]
            .replace(
                [np.inf, -np.inf],
                np.nan
            )
        )

        df = df.dropna(
            subset=feature_columns
        )

        parts.append(
            df[
                feature_columns + ["Label"]
            ]
        )

    # Keep unique source-row identifiers after concatenation.
    data = pd.concat(
        parts,
        ignore_index=True
    )

    data["_source_index"] = np.arange(
        len(data)
    )

    print(
        f"\nUsable samples: {len(data):,}"
    )

    # --------------------------------------------------
    # Create a reproducible stratified stream sample.
    # --------------------------------------------------

    if len(data) <= STREAM_SIZE:

        stream = data.copy()

    else:

        grouped = []
        selected_indices = set()

        class_count = (
            data["Label"]
            .value_counts()
        )

        n_classes = len(class_count)

        base = STREAM_SIZE // n_classes

        remainder = (
            STREAM_SIZE
            - base * n_classes
        )

        for index, (label, count) in enumerate(
            class_count.items()
        ):

            n = base + (
                1 if index < remainder
                else 0
            )

            n = min(
                n,
                int(count)
            )

            candidates = data[
                data["Label"] == label
            ]

            selected = candidates.sample(
                n=n,
                random_state=(
                    RANDOM_STATE + index
                )
            )

            grouped.append(selected)

            selected_indices.update(
                selected["_source_index"].tolist()
            )

        stream = pd.concat(
            grouped,
            ignore_index=True
        )

        # If rare classes prevented the exact requested
        # size, fill only from genuinely unselected rows.
        if len(stream) < STREAM_SIZE:

            remaining = data[
                ~data["_source_index"].isin(
                    selected_indices
                )
            ]

            needed = (
                STREAM_SIZE
                - len(stream)
            )

            if len(remaining) < needed:
                raise RuntimeError(
                    "Not enough unique remaining samples "
                    "to construct the requested stream."
                )

            extra = remaining.sample(
                n=needed,
                random_state=RANDOM_STATE
            )

            stream = pd.concat(
                [stream, extra],
                ignore_index=True
            )

    # Verify source-row uniqueness before shuffling.
    unique_source_rows = (
        stream["_source_index"]
        .nunique()
    )

    if unique_source_rows != len(stream):
        raise RuntimeError(
            "Duplicate source rows detected in E2 stream: "
            f"{len(stream) - unique_source_rows}"
        )

    print(
        f"Unique source rows: "
        f"{unique_source_rows:,}"
    )

    # Shuffle the selected stream.
    stream = stream.sample(
        frac=1.0,
        random_state=RANDOM_STATE
    ).reset_index(
        drop=True
    )

    # Internal verification column is no longer needed.
    stream = stream.drop(
        columns=["_source_index"]
    )

    return stream

def main():

    start = time.time()

    feature_columns, encoder = (
        load_configuration()
    )

    stream = load_stream(
        feature_columns,
        encoder
    )

    print("\n========== E2 STREAM ==========")
    print(
        f"Stream size: {len(stream):,}"
    )

    print("\nStream class distribution:")
    print(
        stream["Label"]
        .value_counts()
        .to_string()
    )

    trainer = OnlineTrainer()

    records = []

    known_predictions = 0
    correct_predictions = 0
    drift_events = 0

    start_learning = time.time()

    for index, row in stream.iterrows():

        sample_number = index + 1

        features = {
            feature: float(row[feature])
            for feature in feature_columns
        }

        raw_label = row["Label"]

        normalized_label = (
            trainer.model.normalize_label(
                raw_label
            )
        )

        result = trainer.learn(
            features,
            raw_label
        )

        prediction = result["prediction"]

        known = prediction != "Unknown"

        correct = (
            known
            and prediction
            == normalized_label
        )

        if known:
            known_predictions += 1

            if correct:
                correct_predictions += 1

        if result["drift"]:
            drift_events += 1

        cumulative_accuracy = (
            correct_predictions
            / known_predictions
            if known_predictions
            else 0.0
        )

        records.append(
            {
                "sample": sample_number,
                "true_label": normalized_label,
                "prediction": prediction,
                "known_prediction": known,
                "correct": correct,
                "confidence_after_learning":
                    result["confidence"],
                "cumulative_prequential_accuracy":
                    cumulative_accuracy,
                "drift": result["drift"],
                "samples_learned":
                    result["samples"],
                "known_predictions":
                    known_predictions,
                "drift_count":
                    result["drift_count"],
            }
        )

        if sample_number in CHECKPOINTS:

            print(
                f"\nCheckpoint {sample_number:,}"
            )
            print(
                f"  Known predictions : "
                f"{known_predictions:,}"
            )
            print(
                f"  Correct           : "
                f"{correct_predictions:,}"
            )
            print(
                f"  Accuracy          : "
                f"{cumulative_accuracy:.6f}"
            )
            print(
                f"  Drift events      : "
                f"{drift_events:,}"
            )

    learning_time = (
        time.time()
        - start_learning
    )

    results = pd.DataFrame(
        records
    )

    final_accuracy = (
        correct_predictions
        / known_predictions
        if known_predictions
        else 0.0
    )

    final_known_rate = (
        known_predictions
        / len(stream)
    )

    print("\n========== E2 FINAL RESULTS ==========")
    print(
        f"Stream samples       : "
        f"{len(stream):,}"
    )
    print(
        f"Known predictions    : "
        f"{known_predictions:,}"
    )
    print(
        f"Known prediction rate: "
        f"{final_known_rate:.6f}"
    )
    print(
        f"Correct predictions  : "
        f"{correct_predictions:,}"
    )
    print(
        f"Prequential accuracy : "
        f"{final_accuracy:.6f}"
    )
    print(
        f"Drift events         : "
        f"{drift_events:,}"
    )
    print(
        f"Learning time        : "
        f"{learning_time:.2f} seconds"
    )

    checkpoint_results = {}

    for checkpoint in CHECKPOINTS:

        subset = results[
            results["sample"] == checkpoint
        ]

        if len(subset) == 0:
            continue

        row = subset.iloc[0]

        checkpoint_results[
            str(checkpoint)
        ] = {
            "known_predictions":
                int(row["known_predictions"]),
            "correct_predictions":
                int(
                    results[
                        results["sample"]
                        <= checkpoint
                    ]["correct"].sum()
                ),
            "prequential_accuracy":
                float(
                    row[
                        "cumulative_prequential_accuracy"
                    ]
                ),
            "drift_count":
                int(
                    row["drift_count"]
                )
        }

    summary = {

        "experiment":
            "E2 - Hoeffding Tree Online Learning",

        "dataset":
            "CIC-IDS2017-derived datasets",

        "stream_size":
            int(len(stream)),

        "random_state":
            RANDOM_STATE,

        "buffer_size":
            10000,

        "learning_algorithm":
            "River HoeffdingTreeClassifier",

        "drift_detector":
            "River ADWIN",

        "known_predictions":
            int(known_predictions),

        "known_prediction_rate":
            float(final_known_rate),

        "correct_predictions":
            int(correct_predictions),

        "prequential_accuracy":
            float(final_accuracy),

        "drift_events":
            int(drift_events),

        "learning_time_seconds":
            float(learning_time),

        "checkpoints":
            checkpoint_results
    }

    with open(
        os.path.join(
            OUTPUT_DIR,
            "e2_online_learning_metrics.json"
        ),
        "w"
    ) as f:

        json.dump(
            summary,
            f,
            indent=2
        )

    results.to_csv(
        os.path.join(
            OUTPUT_DIR,
            "e2_online_learning_trace.csv"
        ),
        index=False
    )

    with open(
        os.path.join(
            OUTPUT_DIR,
            "e2_online_learning_report.txt"
        ),
        "w"
    ) as f:

        f.write(
            "E2 - HOEFFDING TREE ONLINE LEARNING\n"
        )
        f.write("=" * 60 + "\n\n")

        f.write(
            f"Stream size: {len(stream):,}\n"
        )
        f.write(
            f"Known predictions: "
            f"{known_predictions:,}\n"
        )
        f.write(
            f"Known prediction rate: "
            f"{final_known_rate:.6f}\n"
        )
        f.write(
            f"Correct predictions: "
            f"{correct_predictions:,}\n"
        )
        f.write(
            f"Prequential accuracy: "
            f"{final_accuracy:.6f}\n"
        )
        f.write(
            f"Drift events: "
            f"{drift_events:,}\n"
        )
        f.write(
            f"Learning time: "
            f"{learning_time:.2f} seconds\n"
        )

        f.write("\n\nCHECKPOINTS\n")
        f.write("=" * 60 + "\n")

        for checkpoint, values in (
            checkpoint_results.items()
        ):

            f.write(
                f"{checkpoint}: "
                f"accuracy="
                f"{values['prequential_accuracy']:.6f}, "
                f"known="
                f"{values['known_predictions']}, "
                f"drift="
                f"{values['drift_count']}\n"
            )

    print("\n========== E2 COMPLETE ==========")
    print(
        "Saved:"
    )
    print(
        "  reports/e2_online_learning_metrics.json"
    )
    print(
        "  reports/e2_online_learning_trace.csv"
    )
    print(
        "  reports/e2_online_learning_report.txt"
    )

    print(
        f"\nTotal runtime: "
        f"{time.time() - start:.2f} seconds"
    )


if __name__ == "__main__":
    main()
