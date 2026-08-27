from river import drift


class DriftDetector:

    def __init__(self):
        self.detector = drift.ADWIN()
        self.drift_detected = False

    def update(self, value):

        self.detector.update(value)

        self.drift_detected = self.detector.drift_detected

        return self.drift_detected