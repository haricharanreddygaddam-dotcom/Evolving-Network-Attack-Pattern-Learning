import os
import glob
import pandas as pd


class DatasetLoader:

    def __init__(self):
        self.data = None

    def load_folder(self, folder_path):

        csv_files = glob.glob(os.path.join(folder_path, "*.csv"))

        if not csv_files:
            raise FileNotFoundError("No CSV files found in the datasets folder.")

        print("\n========== LOADING DATASETS ==========")

        dataframes = []

        for file in csv_files:

            print(f"Loading: {os.path.basename(file)}")

            df = pd.read_csv(file)

            dataframes.append(df)

        self.data = pd.concat(dataframes, ignore_index=True)

        print("\n========== DATASET SUMMARY ==========")
        print(f"Files Loaded : {len(csv_files)}")
        print(f"Rows         : {self.data.shape[0]}")
        print(f"Columns      : {self.data.shape[1]}")
        print("=====================================")

        return self.data

    def preview(self, rows=5):
        print(self.data.head(rows))

    def info(self):
        print(self.data.info())

    def missing_values(self):
        print(self.data.isnull().sum())

    def get_dataset(self):
        return self.data