from ml.model_manager import ModelManager


class AIDetector:

    def __init__(self):
        self.model = ModelManager()

    def detect(self, features):

        result = self.model.predict(features)

        return {
            "attack": result["attack"],
            "confidence": result["confidence"]
        }