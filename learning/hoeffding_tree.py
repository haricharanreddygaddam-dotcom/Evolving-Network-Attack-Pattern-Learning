from river import tree
from river import metrics


class HoeffdingTreeEngine:

    def __init__(self):
        self.model = tree.HoeffdingTreeClassifier()
        self.metric = metrics.Accuracy()

    def predict(self, features):
        prediction = self.model.predict_one(features)

        if prediction is None:
            return "Unknown"

        return prediction

    def learn(self, features, label):

        prediction = self.model.predict_one(features)

        # Only update accuracy if a prediction exists
        if prediction is not None:
            self.metric.update(label, prediction)

        self.model.learn_one(features, label)

    def accuracy(self):
        return round(self.metric.get(), 4)