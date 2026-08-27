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

        # Make sure every expected feature exists
        for column in self.feature_columns:
            if column not in features.columns:
                features[column] = 0

        # EXACT training order
        features = features[
            self.feature_columns
        ]

        prediction = self.model.predict(
            features
        )

        probability = self.model.predict_proba(
            features
        )

        confidence = probability[0].max()

        attack_name = self.encoder.inverse_transform(
            prediction
        )[0]

        return {
            "attack": attack_name,
            "confidence": float(confidence)
        }