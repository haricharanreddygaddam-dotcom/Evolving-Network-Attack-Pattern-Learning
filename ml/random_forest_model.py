import joblib
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)


class RandomForestModel:

    def __init__(self):

        self.model = RandomForestClassifier(
            n_estimators=100,
            max_depth=20,
            random_state=42,
            n_jobs=-1
        )

    def train(self, X_train, y_train):

        print("\n========== TRAINING RANDOM FOREST ==========")

        self.model.fit(X_train, y_train)

        print("Training Completed!")

    def evaluate(self, X_test, y_test):

        print("\n========== MODEL EVALUATION ==========")

        predictions = self.model.predict(X_test)

        accuracy = accuracy_score(y_test, predictions)

        print(f"Accuracy : {accuracy:.4f}")

        print("\nClassification Report\n")
        print(classification_report(y_test, predictions))

        return accuracy

    def predict(self, sample):

        return self.model.predict(sample)

    def predict_probability(self, sample):

        return self.model.predict_proba(sample)

    def save(self, filename):

        joblib.dump(self.model, filename)

        print(f"\nModel saved as {filename}")

    def load(self, filename):

        self.model = joblib.load(filename)

        print(f"\nLoaded model from {filename}")