import os
import glob
import json
import time
import sys

sys.path.insert(
    0,
    os.path.dirname(
        os.path.dirname(
            os.path.abspath(__file__)
        )
    )
)

import numpy as np
import pandas as pd

from learning.online_trainer import OnlineTrainer


DATASET_DIR = "datasets"
OUTPUT_DIR = "reports"

RANDOM_STATE = 42

# Three controlled environments.
PHASE_SIZE = 10000

PHASES = [
    {
        "name": "Phase 1",
        "attack": "DDoS",
    },
    {
        "name": "Phase 2",
        "attack": "PortScan",
    },
    {
        "name": "Phase 3",
        "attack": "DoS Hulk",
    },
]

CHECKPOINTS = [
    1000,
    2500,
    5000,
    7500,
    10000,
    11000,
    12500,
    15000,
    17500,
    20000,
    22500,
    25000,
    27500,
    30000,
]

os.makedirs(
    OUTPUT_DIR,
    exist_ok=True
)


def load_configuration():

    import joblib

    feature_columns = joblib.load(
        "models/feature_columns.pkl"
    )

    encoder = joblib.load(
        "models/label_encoder.pkl"
    )

    return feature_columns, encoder


def load_dataset(
    feature_columns,
    encoder
):

    allowed_labels = set(
        str(x).strip()
        for x in encoder.classes_
    )

    required = (
        list(feature_columns)
        + ["Label"]
    )

    parts = []

    print(
        "\n========== BUILDING E3 DATA =========="
    )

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

        df.columns = (
            df.columns.str.strip()
        )

        df = df.dropna(
            subset=["Label"]
        )

        df["Label"] = (
            df["Label"]
            .astype(str)
            .str.strip()
        )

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
                feature_columns
                + ["Label"]
            ]
        )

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

    return data


def build_phase(
    data,
    attack_label,
    phase_number
):

    """
    Build one controlled environment:

        50% BENIGN
        50% selected attack

    The selected source rows are unique.
    """

    benign = data[
        data["Label"] == "BENIGN"
    ]

    attack = data[
        data["Label"] == attack_label
    ]

    required_per_class = (
        PHASE_SIZE // 2
    )

    if (
        len(benign)
        < required_per_class
    ):
        raise RuntimeError(
            "Not enough BENIGN samples."
        )

    if (
        len(attack)
        < required_per_class
    ):
        raise RuntimeError(
            f"Not enough {attack_label} "
            "samples."
        )

    benign_sample = benign.sample(
        n=required_per_class,
        random_state=(
            RANDOM_STATE
            + phase_number * 100
            + 1
        )
    )

    attack_sample = attack.sample(
        n=required_per_class,
        random_state=(
            RANDOM_STATE
            + phase_number * 100
            + 2
        )
    )

    phase = pd.concat(
        [
            benign_sample,
            attack_sample,
        ],
        ignore_index=True
    )

    # Shuffle within the phase.
    phase = phase.sample(
        frac=1.0,
        random_state=(
            RANDOM_STATE
            + phase_number * 100
            + 3
        )
    ).reset_index(
        drop=True
    )

    return phase


def build_stream(data):

    print(
        "\n========== BUILDING E3 STREAM =========="
    )

    phases = []

    used_source_indices = set()

    for phase_number, phase_config in enumerate(
        PHASES,
        start=1
    ):

        name = phase_config["name"]
        attack = phase_config["attack"]

        # Only sample from source rows that have not
        # already been assigned to an earlier phase.
        available_data = data[
            ~data["_source_index"].isin(
                used_source_indices
            )
        ].copy()

        phase = build_phase(
            available_data,
            attack,
            phase_number
        )

        # Verify no source row is reused
        # between phases.
        phase_indices = set(
            phase["_source_index"].tolist()
        )

        overlap = (
            used_source_indices
            & phase_indices
        )

        if overlap:
            raise RuntimeError(
                f"Duplicate source rows "
                f"between phases: "
                f"{len(overlap)}"
            )

        used_source_indices.update(
            phase_indices
        )

        phase["phase"] = name
        phase["phase_attack"] = attack

        phases.append(
            phase
        )

        print(
            f"{name}: "
            f"{len(phase):,} samples "
            f"(BENIGN + {attack})"
        )

        print(
            phase["Label"]
            .value_counts()
            .to_string()
        )

    stream = pd.concat(
        phases,
        ignore_index=True
    )

    if len(stream) != (
        PHASE_SIZE
        * len(PHASES)
    ):
        raise RuntimeError(
            "Unexpected E3 stream size."
        )

    if (
        stream["_source_index"]
        .nunique()
        != len(stream)
    ):
        raise RuntimeError(
            "Duplicate source rows detected."
        )

    print(
        "\nUnique source rows: "
        f"{stream['_source_index'].nunique():,}"
    )

    print(
        "\n========== E3 PHASE ORDER =========="
    )

    for i, config in enumerate(
        PHASES,
        start=1
    ):

        start = (
            (i - 1)
            * PHASE_SIZE
            + 1
        )

        end = (
            i
            * PHASE_SIZE
        )

        print(
            f"{config['name']}: "
            f"samples {start:,}–{end:,} "
            f"-> {config['attack']}"
        )

    return stream


def main():

    start_time = time.time()

    feature_columns, encoder = (
        load_configuration()
    )

    data = load_dataset(
        feature_columns,
        encoder
    )

    stream = build_stream(data)

    trainer = OnlineTrainer()

    records = []

    known_predictions = 0
    correct_predictions = 0
    drift_events = 0

    phase_start_accuracy = {}
    phase_end_accuracy = {}

    learning_start = time.time()

    previous_drift_count = 0

    for index, row in stream.iterrows():

        sample_number = index + 1

        phase = row["phase"]
        phase_attack = row[
            "phase_attack"
        ]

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

        prediction = result[
            "prediction"
        ]

        known = (
            prediction != "Unknown"
        )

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

        if sample_number == (
            (PHASES.index(
                next(
                    p for p in PHASES
                    if p["name"] == phase
                )
            ))
            * PHASE_SIZE
            + 1
        ):

            phase_start_accuracy[
                phase
            ] = cumulative_accuracy

        if sample_number % PHASE_SIZE == 0:

            phase_end_accuracy[
                phase
            ] = cumulative_accuracy

        records.append(
            {
                "sample":
                    sample_number,

                "phase":
                    phase,

                "phase_attack":
                    phase_attack,

                "true_label":
                    normalized_label,

                "prediction":
                    prediction,

                "known_prediction":
                    known,

                "correct":
                    correct,

                "confidence_after_learning":
                    result["confidence"],

                "cumulative_prequential_accuracy":
                    cumulative_accuracy,

                "drift":
                    result["drift"],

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
                f"\nCheckpoint "
                f"{sample_number:,}"
            )

            print(
                f"  Phase             : "
                f"{phase}"
            )

            print(
                f"  Dominant attack   : "
                f"{phase_attack}"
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
        - learning_start
    )

    final_accuracy = (
        correct_predictions
        / known_predictions
        if known_predictions
        else 0.0
    )

    known_rate = (
        known_predictions
        / len(stream)
        if len(stream)
        else 0.0
    )

    trace = pd.DataFrame(
        records
    )

    # --------------------------------------------------
    # Calculate phase-specific metrics.
    # --------------------------------------------------

    phase_metrics = {}

    for phase_config in PHASES:

        phase_name = phase_config["name"]

        phase_rows = trace[
            trace["phase"]
            == phase_name
        ]

        phase_known = (
            phase_rows[
                "known_prediction"
            ].sum()
        )

        phase_correct = (
            phase_rows[
                "correct"
            ].sum()
        )

        phase_accuracy = (
            phase_correct
            / phase_known
            if phase_known
            else 0.0
        )

        phase_drifts = (
            phase_rows[
                "drift"
            ].sum()
        )

        phase_metrics[
            phase_name
        ] = {
            "attack":
                phase_config["attack"],

            "samples":
                int(len(phase_rows)),

            "known_predictions":
                int(phase_known),

            "known_prediction_rate":
                float(
                    phase_known
                    / len(phase_rows)
                ),

            "correct_predictions":
                int(phase_correct),

            "prequential_accuracy":
                float(phase_accuracy),

            "drift_events":
                int(phase_drifts),
        }

    # --------------------------------------------------
    # Detect drift positions and delay relative to
    # controlled phase boundaries.
    # --------------------------------------------------

    drift_rows = trace[
        trace["drift"] == True
    ]

    drift_samples = (
        drift_rows["sample"]
        .astype(int)
        .tolist()
    )

    boundaries = [
        PHASE_SIZE + 1,
        (PHASE_SIZE * 2) + 1,
    ]

    drift_detection = []

    for boundary in boundaries:

        candidates = [
            x
            for x in drift_samples
            if x >= boundary
        ]

        first_detection = (
            min(candidates)
            if candidates
            else None
        )

        delay = (
            first_detection - boundary
            if first_detection is not None
            else None
        )

        drift_detection.append(
            {
                "boundary_sample":
                    boundary,

                "first_drift_sample":
                    first_detection,

                "detection_delay_samples":
                    delay,
            }
        )

    results = {
        "experiment":
            "E3 Controlled Concept Drift",

        "random_state":
            RANDOM_STATE,

        "phase_size":
            PHASE_SIZE,

        "total_stream_samples":
            int(len(stream)),

        "feature_count":
            len(feature_columns),

        "phases": [
            {
                "name":
                    x["name"],

                "attack":
                    x["attack"],
            }
            for x in PHASES
        ],

        "known_predictions":
            int(known_predictions),

        "known_prediction_rate":
            float(known_rate),

        "correct_predictions":
            int(correct_predictions),

        "prequential_accuracy":
            float(final_accuracy),

        "drift_events":
            int(drift_events),

        "drift_samples":
            drift_samples,

        "drift_detection":
            drift_detection,

        "phase_metrics":
            phase_metrics,

        "phase_start_accuracy":
            phase_start_accuracy,

        "phase_end_accuracy":
            phase_end_accuracy,

        "learning_time_seconds":
            float(learning_time),

        "total_runtime_seconds":
            float(
                time.time()
                - start_time
            ),
    }

    with open(
        os.path.join(
            OUTPUT_DIR,
            "e3_concept_drift_metrics.json"
        ),
        "w"
    ) as f:

        json.dump(
            results,
            f,
            indent=2
        )

    trace.to_csv(
        os.path.join(
            OUTPUT_DIR,
            "e3_concept_drift_trace.csv"
        ),
        index=False
    )

    with open(
        os.path.join(
            OUTPUT_DIR,
            "e3_concept_drift_report.txt"
        ),
        "w"
    ) as f:

        f.write(
            "E3 CONTROLLED CONCEPT DRIFT "
            "EVALUATION\\n"
        )

        f.write(
            "================================\\n\\n"
        )

        f.write(
            f"Stream samples: "
            f"{len(stream):,}\\n"
        )

        f.write(
            f"Known predictions: "
            f"{known_predictions:,}\\n"
        )

        f.write(
            f"Known prediction rate: "
            f"{known_rate:.6f}\\n"
        )

        f.write(
            f"Correct predictions: "
            f"{correct_predictions:,}\\n"
        )

        f.write(
            f"Prequential accuracy: "
            f"{final_accuracy:.6f}\\n"
        )

        f.write(
            f"Drift events: "
            f"{drift_events}\\n"
        )

        f.write(
            f"Learning time: "
            f"{learning_time:.2f} seconds\\n\\n"
        )

        f.write(
            "PHASE METRICS\\n"
            "-------------\\n"
        )

        for name, metrics in (
            phase_metrics.items()
        ):

            f.write(
                f"{name}: "
                f"{metrics}\\n"
            )

        f.write(
            "\\nDRIFT DETECTION\\n"
            "----------------\\n"
        )

        for item in drift_detection:

            f.write(
                f"{item}\\n"
            )

        f.write(
            "\\nDRIFT SAMPLES\\n"
            "--------------\\n"
        )

        f.write(
            str(drift_samples)
            + "\\n"
        )

    print(
        "\n========== E3 FINAL RESULTS =========="
    )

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
        f"{known_rate:.6f}"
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

    print(
        "\nDrift detection:"
    )

    for item in drift_detection:

        print(
            f"  Boundary "
            f"{item['boundary_sample']:,}"
            f" -> "
            f"{item['first_drift_sample']}"
            f" "
            f"(delay="
            f"{item['detection_delay_samples']})"
        )

    print(
        "\nPhase metrics:"
    )

    for name, metrics in (
        phase_metrics.items()
    ):

        print(
            f"  {name} "
            f"({metrics['attack']}): "
            f"accuracy="
            f"{metrics['prequential_accuracy']:.6f}, "
            f"drifts="
            f"{metrics['drift_events']}"
        )

    print(
        "\n========== E3 COMPLETE =========="
    )

    print(
        "Saved:"
    )

    print(
        "  reports/e3_concept_drift_metrics.json"
    )

    print(
        "  reports/e3_concept_drift_trace.csv"
    )

    print(
        "  reports/e3_concept_drift_report.txt"
    )


if __name__ == "__main__":
    main()
