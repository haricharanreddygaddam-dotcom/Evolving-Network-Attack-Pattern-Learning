from learning.feature_buffer import FeatureBuffer
from learning.hoeffding_tree import HoeffdingTreeEngine
from learning.drift_detector import DriftDetector


class OnlineTrainer:

    def __init__(self, buffer_size=10000):

        self.buffer = FeatureBuffer(buffer_size)
        self.model = HoeffdingTreeEngine()
        self.drift = DriftDetector()

        self.total_samples = 0
        self.drift_count = 0

    def predict(self, features):

        prediction = self.model.predict(features)

        return prediction

    def learn(self, features, label):

        self.buffer.add(features)

        prediction = self.model.predict(features)

        # Check prediction correctness
        if prediction != "Unknown":

            correct = 1 if prediction == label else 0

            drift = self.drift.update(correct)

            if drift:
                self.drift_count += 1

        # Learn the new sample
        self.model.learn(features, label)

        self.total_samples += 1

        return {
            "prediction": prediction,
            "drift": drift if prediction != "Unknown" else False,
            "accuracy": self.model.accuracy(),
            "samples": self.total_samples,
            "drift_count": self.drift_count
        }