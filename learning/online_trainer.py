from learning.feature_buffer import FeatureBuffer
from learning.hoeffding_tree import HoeffdingTreeEngine
from learning.drift_detector import DriftDetector


class OnlineTrainer:

    def __init__(
        self,
        buffer_size=10000
    ):

        self.buffer = FeatureBuffer(
            buffer_size
        )

        self.model = HoeffdingTreeEngine()

        self.drift = DriftDetector()

        self.total_samples = 0

        self.drift_count = 0

        self.known_predictions = 0


    # ========================================================
    # PREDICT
    # ========================================================

    def predict(
        self,
        features
    ):

        return self.model.predict(
            features
        )


    # ========================================================
    # PREDICT WITH CONFIDENCE
    # ========================================================

    def predict_with_confidence(
        self,
        features
    ):

        return self.model.predict_with_confidence(
            features
        )


    # ========================================================
    # LEARN
    # ========================================================

    def learn(
        self,
        features,
        label
    ):

        # ----------------------------------------------------
        # Normalize label
        # ----------------------------------------------------

        normalized_label = (
            self.model.normalize_label(
                label
            )
        )


        # ----------------------------------------------------
        # Store feature sample
        # ----------------------------------------------------

        try:

            self.buffer.add(
                features
            )

        except Exception as error:

            print(
                f"⚠️ Feature buffer update failed: {error}"
            )


        # ----------------------------------------------------
        # Predict BEFORE learning
        # ----------------------------------------------------

        prediction = self.model.predict(
            features
        )


        # ----------------------------------------------------
        # Drift state
        # ----------------------------------------------------

        drift_detected = False


        # ----------------------------------------------------
        # Evaluate known prediction
        # ----------------------------------------------------

        if prediction != "Unknown":

            self.known_predictions += 1


            correct = (
                1
                if prediction == normalized_label
                else 0
            )


            drift_detected = (
                self.drift.update(
                    correct
                )
            )


            if drift_detected:

                self.drift_count += 1


        # ----------------------------------------------------
        # Learn sample
        # ----------------------------------------------------

        self.model.learn(
            features,
            normalized_label
        )


        self.total_samples += 1


        # ----------------------------------------------------
        # Current model confidence
        # ----------------------------------------------------

        confidence_result = (
            self.model.predict_with_confidence(
                features
            )
        )


        return {

            "prediction":
                prediction,

            "label":
                normalized_label,

            "confidence":
                confidence_result.get(
                    "confidence",
                    0.0
                ),

            "accuracy":
                self.model.accuracy(),

            "drift":
                bool(
                    drift_detected
                ),

            "samples":
                self.total_samples,

            "known_predictions":
                self.known_predictions,

            "drift_count":
                self.drift_count,

            "classes":
                self.model.classes()

        }