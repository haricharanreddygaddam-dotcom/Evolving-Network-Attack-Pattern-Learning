from learning.online_trainer import OnlineTrainer


class LearningBot:

    def __init__(self):
        self.trainer = OnlineTrainer()
        self.total_predictions = 0

    def analyze(self, features):

        prediction = self.trainer.predict(features)

        self.total_predictions += 1

        return {
            "prediction": prediction,
            "confidence": self.trainer.model.accuracy()
        }

    def learn(self, features, label):

        return self.trainer.learn(features, label)