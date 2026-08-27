from learning.online_trainer import OnlineTrainer


trainer = OnlineTrainer()


samples = [
    (
        {
            "Flow Duration": 100,
            "Flow Packets/s": 10,
            "Flow Bytes/s": 500,
            "Total Fwd Packets": 5
        },
        "BENIGN"
    ),

    (
        {
            "Flow Duration": 200,
            "Flow Packets/s": 20,
            "Flow Bytes/s": 1000,
            "Total Fwd Packets": 10
        },
        "BENIGN"
    ),

    (
        {
            "Flow Duration": 50,
            "Flow Packets/s": 500,
            "Flow Bytes/s": 50000,
            "Total Fwd Packets": 100
        },
        "DoS"
    )
]


print("\n========== ONLINE LEARNING TEST ==========")

for features, label in samples:

    result = trainer.learn(features, label)

    print("\nPrediction :", result["prediction"])
    print("Label      :", label)
    print("Accuracy   :", result["accuracy"])
    print("Drift      :", result["drift"])
    print("Samples    :", result["samples"])

print("\nDrifts Detected :", trainer.drift_count)