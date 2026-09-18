import joblib
import pandas as pd


class ModelManager:

    def __init__(self):

        self.model = joblib.load(
            "models/random_forest_model.pkl"
        )

        self.encoder = joblib.load(
            "models/label_encoder.pkl"
        )

        self.feature_columns = joblib.load(
            "models/feature_columns.pkl"
        )

        print(
            f"✅ Model loaded with "
            f"{len(self.feature_columns)} features"
        )

    def predict(self, features):

        if isinstance(features, dict):
            features = pd.DataFrame([features])

        if not isinstance(features, pd.DataFrame):
            raise TypeError(
                "features must be a dictionary "
                "or pandas DataFrame"
            )

        # ==================================================
        # STRICT FEATURE VALIDATION
        # ==================================================

        missing = [
            column
            for column in self.feature_columns
            if column not in features.columns
        ]

        if missing:

            raise ValueError(
                "MODEL FEATURE VALIDATION FAILED. "
                "Missing required features: "
                + ", ".join(missing)
            )

        # ==================================================
        # SELECT EXACT TRAINING FEATURES
        # ==================================================

        features = features[
            self.feature_columns
        ].copy()

        # ==================================================
        # NUMERIC VALIDATION
        # ==================================================

        non_numeric = [
            column
            for column in features.columns
            if not pd.api.types.is_numeric_dtype(
                features[column]
            )
        ]

        if non_numeric:

            raise TypeError(
                "MODEL FEATURE VALIDATION FAILED. "
                "Non-numeric features: "
                + ", ".join(non_numeric)
            )

        # ==================================================
        # NaN / INFINITY VALIDATION
        # ==================================================

        invalid_mask = (
            features.isna()
            | features.isin([float("inf"), float("-inf")])
        )

        invalid_columns = list(
            features.columns[
                invalid_mask.any(axis=0)
            ]
        )

        if invalid_columns:

            raise ValueError(
                "MODEL FEATURE VALIDATION FAILED. "
                "NaN or infinite values found in: "
                + ", ".join(invalid_columns)
            )

        # ==================================================
        # MODEL PREDICTION
        # ==================================================

        prediction = self.model.predict(
            features
        )

        probability = self.model.predict_proba(
            features
        )

        confidence = probability[0].max() * 100.0

        attack_name = self.encoder.inverse_transform(
            prediction
        )[0]

        return {
            "attack": attack_name,
            "confidence": float(confidence)
        }
