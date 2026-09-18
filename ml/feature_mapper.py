def map_features(live_features, expected_features):
    """
    Convert live NetFlow features into the exact feature structure
    expected by the trained ML model.

    Missing model features are treated as an error rather than
    silently replaced with zero.
    """

    if not isinstance(live_features, dict):
        raise TypeError(
            "live_features must be a dictionary"
        )

    if not expected_features:
        raise ValueError(
            "expected_features cannot be empty"
        )

    missing = [
        feature
        for feature in expected_features
        if feature not in live_features
    ]

    if missing:
        raise ValueError(
            "Missing required model features: "
            + ", ".join(missing)
        )

    # Select ONLY trained model features and preserve
    # the exact order stored in feature_columns.pkl.
    mapped = {
        feature: live_features[feature]
        for feature in expected_features
    }

    return mapped
