from models.online_model import model


def train(features, label):

    model.learn_one(features, label)