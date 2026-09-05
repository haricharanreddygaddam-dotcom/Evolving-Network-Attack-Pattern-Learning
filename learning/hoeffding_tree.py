from river import tree
from river import metrics


class HoeffdingTreeEngine:

    def __init__(self):

        self.model = tree.HoeffdingTreeClassifier()

        self.metric = metrics.Accuracy()

        self.total_learned = 0


    # ========================================================
    # NORMALIZE LABEL
    # ========================================================

    @staticmethod
    def normalize_label(label):

        if label is None:
            return "UNKNOWN"

        value = str(label).strip().upper()

        aliases = {

            "NORMAL": "BENIGN",
            "SAFE": "BENIGN",
            "NONE": "BENIGN",
            "NO THREAT": "BENIGN",

            "DOS": "DOS",

            "DDOS": "DDOS",

            "PORT_SCAN": "PORT SCAN",
            "PORTSCAN": "PORT SCAN",

            "BRUTE_FORCE": "BRUTE FORCE",
            "BRUTEFORCE": "BRUTE FORCE",

            "SQLI": "SQL INJECTION",
            "SQL_INJECTION": "SQL INJECTION",

            "UNKNOWN": "UNKNOWN"

        }

        return aliases.get(
            value,
            value
        )


    # ========================================================
    # PREDICT
    # ========================================================

    def predict(self, features):

        if not isinstance(features, dict):
            return "Unknown"

        try:

            prediction = self.model.predict_one(
                features
            )

        except Exception as error:

            print(
                f"⚠️ Hoeffding prediction failed: {error}"
            )

            return "Unknown"


        if prediction is None:

            return "Unknown"


        return self.normalize_label(
            prediction
        )


    # ========================================================
    # PREDICT WITH CONFIDENCE
    # ========================================================

    def predict_with_confidence(
        self,
        features
    ):

        if not isinstance(features, dict):

            return {
                "prediction": "Unknown",
                "confidence": 0.0
            }


        try:

            probabilities = (
                self.model.predict_proba_one(
                    features
                )
            )

        except Exception as error:

            print(
                f"⚠️ Probability prediction failed: {error}"
            )

            probabilities = {}


        if not probabilities:

            return {
                "prediction": "Unknown",
                "confidence": 0.0
            }


        prediction = max(
            probabilities,
            key=probabilities.get
        )


        confidence = float(
            probabilities.get(
                prediction,
                0.0
            )
        )


        return {

            "prediction":
                self.normalize_label(
                    prediction
                ),

            "confidence":
                round(
                    confidence * 100,
                    2
                )

        }


    # ========================================================
    # LEARN
    # ========================================================

    def learn(
        self,
        features,
        label
    ):

        if not isinstance(
            features,
            dict
        ):

            return


        normalized_label = (
            self.normalize_label(
                label
            )
        )


        # ----------------------------------------------------
        # Prequential prediction
        # ----------------------------------------------------

        prediction = self.predict(
            features
        )


        # ----------------------------------------------------
        # Update metric only when prediction exists
        # ----------------------------------------------------

        if prediction != "Unknown":

            self.metric.update(
                normalized_label,
                prediction
            )


        # ----------------------------------------------------
        # Learn new sample
        # ----------------------------------------------------

        try:

            self.model.learn_one(
                features,
                normalized_label
            )

            self.total_learned += 1

        except Exception as error:

            print(
                f"⚠️ Hoeffding learning failed: {error}"
            )


    # ========================================================
    # ACCURACY
    # ========================================================

    def accuracy(self):

        return round(
            self.metric.get(),
            4
        )


    # ========================================================
    # CLASS DISTRIBUTION
    # ========================================================

    def classes(self):

        try:

            return list(
                self.model.classes
            )

        except Exception:

            return []