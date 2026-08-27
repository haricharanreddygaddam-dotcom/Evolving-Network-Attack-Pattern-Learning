from learning.drift_detector import DriftDetector

detector = DriftDetector()

results = [

1,1,1,1,1,1,1,1,1,1,

0,0,0,0,0,0,0,0,0,0

]

for r in results:

    if detector.update(r):

        print("⚠ Drift Detected")