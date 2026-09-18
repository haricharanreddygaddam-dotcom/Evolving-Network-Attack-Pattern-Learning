def map_features(live_features, expected_features):
    """
    Convert live NetFlow features into the feature structure
    expected by the trained ML model.
    """

    mapped = {}

    for feature in expected_features:
        mapped[feature] = live_features.get(feature, 0.0)

    return mapped