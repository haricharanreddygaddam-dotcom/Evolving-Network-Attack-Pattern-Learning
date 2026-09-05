from learning.online_trainer import OnlineTrainer


class LearningBot:

    def __init__(self):

        self.trainer = OnlineTrainer()

        self.total_predictions = 0


    # ========================================================
    # ANALYZE
    # ========================================================

    def analyze(
        self,
        features
    ):

        result = (
            self.trainer.predict_with_confidence(
                features
            )
        )


        self.total_predictions += 1


        return {

            "prediction":
                result.get(
                    "prediction",
                    "Unknown"
                ),

            "confidence":
                result.get(
                    "confidence",
                    0.0
                ),

            "accuracy":
                self.trainer.model.accuracy(),

            "samples":
                self.trainer.total_samples

        }


    # ========================================================
    # LEARN
    # ========================================================

    def learn(
        self,
        features,
        label
    ):

        return self.trainer.learn(
            features,
            label
        )