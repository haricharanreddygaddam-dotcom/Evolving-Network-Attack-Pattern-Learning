import joblib
import pandas as pd

from ml.feature_mapper import map_features


# Load trained model and exact feature list
model = joblib.load("models/random_forest_model.pkl")
feature_columns = joblib.load("models/feature_columns.pkl")


def predict(features):

    # Map live features to the features expected by the model
    mapped_features = map_features(
        features,
        feature_columns
    )

    # IMPORTANT:
    # Create DataFrame using the exact training feature order
    sample = pd.DataFrame(
        [mapped_features],
        columns=feature_columns
    )

    # Predict
    prediction = model.predict(sample)[0]

    # Prediction probability
    probability = model.predict_proba(sample)[0].max()

    return prediction, probability