from collections import deque


class FeatureBuffer:

    def __init__(self, size=10000):

        self.buffer = deque(maxlen=size)

    def add(self, features):

        self.buffer.append(features)

    def latest(self):

        if len(self.buffer) == 0:
            return None

        return self.buffer[-1]

    def get_all(self):

        return list(self.buffer)

    def size(self):

        return len(self.buffer)

    def clear(self):

        self.buffer.clear()