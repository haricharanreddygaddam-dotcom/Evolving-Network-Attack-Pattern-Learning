from river import drift

adwin = drift.ADWIN()


def detect_drift(error):

    adwin.update(error)

    return adwin.drift_detected