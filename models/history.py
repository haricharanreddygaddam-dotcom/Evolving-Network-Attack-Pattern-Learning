class FeatureHistory:

    def __init__(self):

        self.features = []

        self.labels = []

    def add(self, feature, label):

        self.features.append(feature)

        self.labels.append(label)

    def size(self):

        return len(self.features)

    def latest(self):

        if self.features:
            return self.features[-1]

        return None


history = FeatureHistory()