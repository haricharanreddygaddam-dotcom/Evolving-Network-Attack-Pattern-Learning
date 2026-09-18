import os
import glob
import json
import time

import joblib
import numpy as np
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix,
)
from sklearn.model_selection import train_test_split


DATASET_DIR = "datasets"

MODEL_PATH = "models/random_forest_model.pkl"
FEATURE_PATH = "models/feature_columns.pkl"
ENCODER_PATH = "models/label_encoder.pkl"

RANDOM_STATE = 42
TEST_SIZE = 0.20

os.makedirs("reports", exist_ok=True)


def load_model_configuration():
    """Load the existing model configuration without modifying it."""

    existing_model = joblib.load(MODEL_PATH)
    feature_columns = joblib.load(FEATURE_PATH)
    encoder = joblib.load(ENCODER_PATH)

    print("\n========== EXISTING MODEL CONFIGURATION ==========")
    print(f"Features : {len(feature_columns)}")
    print(f"Classes  : {len(encoder.classes_)}")
    print(f"Trees    : {existing_model.n_estimators}")
    print(f"Max depth: {existing_model.max_depth}")

    print("\nClasses:")
    for i, label in enumerate(encoder.classes_):
        print(f"  {i:2d}: {label}")

    return feature_columns, encoder, existing_model


def load_datasets(feature_columns, encoder):
    """
    Load the CIC-IDS2017 CSV files one at a time.

    Only the 78 model features plus Label are retained.
    """

    csv_files = sorted(glob.glob(os.path.join(DATASET_DIR, "*.csv")))

    if not csv_files:
        raise FileNotFoundError(
            f"No CSV files found in {DATASET_DIR}"
        )

    allowed_labels = set(encoder.classes_)

    parts = []
    total_rows = 0
    excluded_rows = 0

    print("\n========== LOADING DATASETS ==========")

    required_columns = list(feature_columns) + ["Label"]

    for file in csv_files:

        name = os.path.basename(file)

        print(f"\nLoading: {name}")

        # Read only columns required by the model.
        df = pd.read_csv(
            file,
            usecols=lambda c: c.strip() in required_columns
        )

        # Normalize column names exactly as the project preprocessing does.
        df.columns = df.columns.str.strip()

        rows_before = len(df)
        total_rows += rows_before

        # Remove missing labels.
        df = df.dropna(subset=["Label"])

        # Normalize labels.
        df["Label"] = df["Label"].astype(str).str.strip()

        # Explicitly exclude classes unsupported by the trained model.
        unsupported = ~df["Label"].isin(allowed_labels)

        excluded = int(unsupported.sum())
        excluded_rows += excluded

        if excluded:
            print(
                f"  Excluding unsupported labels: {excluded:,}"
            )

        df = df.loc[~unsupported].copy()

        # Convert model features to numeric.
        for column in feature_columns:
            df[column] = pd.to_numeric(
                df[column],
                errors="coerce"
            )

        # Replace infinity with NaN.
        df[feature_columns] = df[feature_columns].replace(
            [np.inf, -np.inf],
            np.nan
        )

        # Remove invalid feature rows.
        before_invalid = len(df)

        df = df.dropna(
            subset=feature_columns
        )

        removed_invalid = before_invalid - len(df)

        if removed_invalid:
            print(
                f"  Removed invalid rows: {removed_invalid:,}"
            )

        print(
            f"  Usable rows: {len(df):,}"
        )

        parts.append(
            df[feature_columns + ["Label"]]
        )

    print("\n========== DATASET LOADING COMPLETE ==========")
    print(f"Original rows       : {total_rows:,}")
    print(f"Unsupported rows    : {excluded_rows:,}")
    print(
        f"Usable rows         : "
        f"{sum(len(x) for x in parts):,}"
    )

    data = pd.concat(
        parts,
        ignore_index=True
    )

    return data, total_rows, excluded_rows


def main():

    start = time.time()

    feature_columns, encoder, existing_model = (
        load_model_configuration()
    )

    data, original_rows, unsupported_rows = load_datasets(
        feature_columns,
        encoder
    )

    print("\n========== FINAL DATASET ==========")
    print(f"Rows    : {len(data):,}")
    print(f"Features: {len(feature_columns)}")

    print("\nClass distribution:")
    print(
        data["Label"]
        .value_counts()
        .to_string()
    )

    X = data[feature_columns].copy()

    # Convert string labels into the exact numeric encoding
    # used by the saved model.
    y = encoder.transform(
        data["Label"]
    )

    print("\n========== TRAIN / TEST SPLIT ==========")

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=TEST_SIZE,
        random_state=RANDOM_STATE,
        stratify=y,
    )

    print(f"Training samples: {len(X_train):,}")
    print(f"Testing samples : {len(X_test):,}")

    print("\n========== TRAINING RANDOM FOREST ==========")

    model = RandomForestClassifier(
        n_estimators=existing_model.n_estimators,
        max_depth=existing_model.max_depth,
        random_state=RANDOM_STATE,
        n_jobs=-1
    )

    training_start = time.time()

    model.fit(
        X_train,
        y_train
    )

    training_time = time.time() - training_start

    print(
        f"\nTraining completed in "
        f"{training_time:.2f} seconds"
    )

    print("\n========== EVALUATION ==========")

    evaluation_start = time.time()

    predictions = model.predict(
        X_test
    )

    evaluation_time = time.time() - evaluation_start

    accuracy = accuracy_score(
        y_test,
        predictions
    )

    precision_macro = precision_score(
        y_test,
        predictions,
        average="macro",
        zero_division=0
    )

    recall_macro = recall_score(
        y_test,
        predictions,
        average="macro",
        zero_division=0
    )

    f1_macro = f1_score(
        y_test,
        predictions,
        average="macro",
        zero_division=0
    )

    precision_weighted = precision_score(
        y_test,
        predictions,
        average="weighted",
        zero_division=0
    )

    recall_weighted = recall_score(
        y_test,
        predictions,
        average="weighted",
        zero_division=0
    )

    f1_weighted = f1_score(
        y_test,
        predictions,
        average="weighted",
        zero_division=0
    )

    labels = np.arange(
        len(encoder.classes_)
    )

    report = classification_report(
        y_test,
        predictions,
        labels=labels,
        target_names=encoder.classes_,
        output_dict=True,
        zero_division=0
    )

    matrix = confusion_matrix(
        y_test,
        predictions,
        labels=labels
    )

    print("\n========== E1 RESULTS ==========")
    print(f"Accuracy          : {accuracy:.6f}")
    print(f"Macro Precision   : {precision_macro:.6f}")
    print(f"Macro Recall      : {recall_macro:.6f}")
    print(f"Macro F1          : {f1_macro:.6f}")
    print(f"Weighted Precision: {precision_weighted:.6f}")
    print(f"Weighted Recall   : {recall_weighted:.6f}")
    print(f"Weighted F1       : {f1_weighted:.6f}")
    print(f"Evaluation time   : {evaluation_time:.2f} seconds")

    print("\n========== PER-CLASS RESULTS ==========")

    for label in encoder.classes_:
        values = report[label]

        print(
            f"{label:30s} "
            f"P={values['precision']:.4f} "
            f"R={values['recall']:.4f} "
            f"F1={values['f1-score']:.4f} "
            f"N={int(values['support']):,}"
        )

    # Save metrics.
    summary = {
        "experiment": "E1 - Random Forest Baseline",
        "dataset": "CIC-IDS2017-derived datasets",
        "total_original_rows": int(original_rows),
        "unsupported_rows_excluded": int(unsupported_rows),
        "features": int(len(feature_columns)),
        "classes": [
            str(x)
            for x in encoder.classes_
        ],
        "test_size": TEST_SIZE,
        "random_state": RANDOM_STATE,
        "n_estimators": int(existing_model.n_estimators),
        "max_depth": int(existing_model.max_depth),
        "training_samples": int(len(X_train)),
        "testing_samples": int(len(X_test)),
        "training_time_seconds": training_time,
        "evaluation_time_seconds": evaluation_time,
        "accuracy": float(accuracy),
        "macro_precision": float(precision_macro),
        "macro_recall": float(recall_macro),
        "macro_f1": float(f1_macro),
        "weighted_precision": float(precision_weighted),
        "weighted_recall": float(recall_weighted),
        "weighted_f1": float(f1_weighted),
        "classification_report": report,
        "confusion_matrix": matrix.tolist(),
    }

    with open(
        "reports/e1_baseline_metrics.json",
        "w"
    ) as f:
        json.dump(
            summary,
            f,
            indent=2
        )

    # Save human-readable report.
    with open(
        "reports/e1_baseline_report.txt",
        "w"
    ) as f:

        f.write(
            "E1 - RANDOM FOREST BASELINE EVALUATION\n"
        )
        f.write("=" * 55 + "\n\n")

        f.write(
            f"Features: {len(feature_columns)}\n"
        )
        f.write(
            f"Classes: {len(encoder.classes_)}\n"
        )
        f.write(
            f"Train/Test split: "
            f"{1-TEST_SIZE:.0%}/{TEST_SIZE:.0%}\n"
        )
        f.write(
            f"Random state: {RANDOM_STATE}\n"
        )
        f.write(
            f"Trees: {existing_model.n_estimators}\n"
        )
        f.write(
            f"Max depth: {existing_model.max_depth}\n\n"
        )

        f.write(
            f"Accuracy: {accuracy:.6f}\n"
        )
        f.write(
            f"Macro Precision: {precision_macro:.6f}\n"
        )
        f.write(
            f"Macro Recall: {recall_macro:.6f}\n"
        )
        f.write(
            f"Macro F1: {f1_macro:.6f}\n"
        )
        f.write(
            f"Weighted Precision: "
            f"{precision_weighted:.6f}\n"
        )
        f.write(
            f"Weighted Recall: "
            f"{recall_weighted:.6f}\n"
        )
        f.write(
            f"Weighted F1: {f1_weighted:.6f}\n"
        )

        f.write("\n\nPER-CLASS RESULTS\n")
        f.write("=" * 55 + "\n")

        for label in encoder.classes_:
            values = report[label]

            f.write(
                f"{label}: "
                f"Precision={values['precision']:.6f}, "
                f"Recall={values['recall']:.6f}, "
                f"F1={values['f1-score']:.6f}, "
                f"Support={int(values['support'])}\n"
            )

        f.write("\n\nCONFUSION MATRIX\n")
        f.write("=" * 55 + "\n")

        f.write(
            "Rows = true class; Columns = predicted class\n\n"
        )

        for row in matrix:
            f.write(
                " ".join(
                    f"{int(value):8d}"
                    for value in row
                )
                + "\n"
            )

    total_time = time.time() - start

    print(
        "\n========== COMPLETE =========="
    )

    print(
        f"Total experiment time: "
        f"{total_time:.2f} seconds"
    )

    print(
        "\nResults saved to:"
    )
    print(
        "  reports/e1_baseline_metrics.json"
    )
    print(
        "  reports/e1_baseline_report.txt"
    )


if __name__ == "__main__":
    main()
