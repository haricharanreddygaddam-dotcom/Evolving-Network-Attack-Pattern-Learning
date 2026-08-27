import numpy as np
import pandas as pd

from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from sklearn.impute import SimpleImputer


class DataPreprocessor:

    def __init__(self):
        self.encoder = LabelEncoder()
        self.imputer = SimpleImputer(strategy="median")

    def preprocess(self, data):

        print("\n========== PREPROCESSING ==========")

        # Remove spaces from column names
        data.columns = data.columns.str.strip()

        # Replace infinite values
        data = data.replace([np.inf, -np.inf], np.nan)

        # Remove duplicate rows
        data = data.drop_duplicates()

        # Ensure label column exists
        if "Label" not in data.columns:
            raise Exception("Label column not found")

        # Remove rows without labels
        data = data.dropna(subset=["Label"])

        # Split features and labels
        X = data.drop(columns=["Label"])
        y = data["Label"]

        # Keep only numeric columns
        X = X.select_dtypes(include=["number"])

        # Fill missing values
        X = pd.DataFrame(
            self.imputer.fit_transform(X),
            columns=X.columns
        )

        # Encode labels
        y = self.encoder.fit_transform(y)

        print(f"Samples : {len(X)}")
        print(f"Features: {X.shape[1]}")
        print(f"Classes : {len(self.encoder.classes_)}")

        return X, y

    def split(self, X, y):

        return train_test_split(
            X,
            y,
            test_size=0.2,
            random_state=42,
            
        )

    def classes(self):
        return self.encoder.classes_