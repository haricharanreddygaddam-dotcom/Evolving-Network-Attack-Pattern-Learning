from learning.online_trainer import OnlineTrainer


trainer = OnlineTrainer()


# ============================================================
# TRAINING STREAM
# ============================================================

samples = [

    # --------------------------------------------------------
    # BENIGN
    # --------------------------------------------------------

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
            "Flow Duration": 120,
            "Flow Packets/s": 12,
            "Flow Bytes/s": 600,
            "Total Fwd Packets": 6
        },
        "BENIGN"
    ),

    (
        {
            "Flow Duration": 150,
            "Flow Packets/s": 15,
            "Flow Bytes/s": 700,
            "Total Fwd Packets": 7
        },
        "BENIGN"
    ),


    # --------------------------------------------------------
    # DOS
    # --------------------------------------------------------

    (
        {
            "Flow Duration": 50,
            "Flow Packets/s": 500,
            "Flow Bytes/s": 50000,
            "Total Fwd Packets": 100
        },
        "DOS"
    ),

    (
        {
            "Flow Duration": 40,
            "Flow Packets/s": 600,
            "Flow Bytes/s": 60000,
            "Total Fwd Packets": 120
        },
        "DOS"
    ),

    (
        {
            "Flow Duration": 45,
            "Flow Packets/s": 550,
            "Flow Bytes/s": 55000,
            "Total Fwd Packets": 110
        },
        "DOS"
    ),

    (
        {
            "Flow Duration": 35,
            "Flow Packets/s": 700,
            "Flow Bytes/s": 70000,
            "Total Fwd Packets": 140
        },
        "DOS"
    ),


    # --------------------------------------------------------
    # BENIGN AGAIN
    # --------------------------------------------------------

    (
        {
            "Flow Duration": 130,
            "Flow Packets/s": 11,
            "Flow Bytes/s": 550,
            "Total Fwd Packets": 5
        },
        "BENIGN"
    ),

    (
        {
            "Flow Duration": 140,
            "Flow Packets/s": 13,
            "Flow Bytes/s": 650,
            "Total Fwd Packets": 6
        },
        "BENIGN"
    ),


    # --------------------------------------------------------
    # DOS AGAIN
    # --------------------------------------------------------

    (
        {
            "Flow Duration": 30,
            "Flow Packets/s": 800,
            "Flow Bytes/s": 80000,
            "Total Fwd Packets": 160
        },
        "DOS"
    )

]


print(
    "\n========== ONLINE LEARNING TEST =========="
)


for index, (
    features,
    label
) in enumerate(
    samples,
    start=1
):

    result = trainer.learn(
        features,
        label
    )


    print(
        f"\n----- SAMPLE {index} -----"
    )


    print(
        "Prediction        :",
        result["prediction"]
    )


    print(
        "Label             :",
        result["label"]
    )


    print(
        "Confidence        :",
        f'{result["confidence"]}%'
    )


    print(
        "Accuracy          :",
        result["accuracy"]
    )


    print(
        "Drift             :",
        result["drift"]
    )


    print(
        "Samples           :",
        result["samples"]
    )


    print(
        "Known Predictions :",
        result["known_predictions"]
    )


    print(
        "Classes           :",
        result["classes"]
    )


print(
    "\n=========================================="
)


print(
    "Total Samples :",
    trainer.total_samples
)


print(
    "Drifts Detected :",
    trainer.drift_count
)


print(
    "Final Accuracy :",
    trainer.model.accuracy()
)


print(
    "Learned Classes :",
    trainer.model.classes()
)