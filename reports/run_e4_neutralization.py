import csv
import json
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

# Allow imports from the Cyber-Ai project root when this file
# is executed as reports/run_e4_neutralization.py.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from detection.ai_detector import AIDetector
from detection.netflow_feature_extractor import NetFlowFeatureExtractor
from bots.guardian.guardian_bot import GuardianBot
from simulation.simulation_engine import (
    create_ddos_flow,
    calculate_simulation_score,
)


TRIALS = 10
TEST_IP_BASE = "192.0.2."

REPORT_DIR = Path("reports")
CSV_PATH = REPORT_DIR / "e4_neutralization_trials.csv"
JSON_PATH = REPORT_DIR / "e4_neutralization_metrics.json"
TXT_PATH = REPORT_DIR / "e4_neutralization_report.txt"


def pf_table_contains(ip):
    result = subprocess.run(
        [
            "sudo",
            "/sbin/pfctl",
            "-a",
            "cyber-ai",
            "-t",
            "cyber_ai_blocked",
            "-T",
            "show",
        ],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )

    if result.returncode != 0:
        return False

    return any(
        line.strip() == ip
        for line in result.stdout.splitlines()
    )


def remove_test_ip(ip):
    subprocess.run(
        [
            "sudo",
            "/sbin/pfctl",
            "-a",
            "cyber-ai",
            "-t",
            "cyber_ai_blocked",
            "-T",
            "delete",
            ip,
        ],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )

    return not pf_table_contains(ip)


def main():
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    print("=" * 72)
    print("E4 — AUTOMATED THREAT NEUTRALIZATION EXPERIMENT")
    print("=" * 72)
    print(f"Trials       : {TRIALS}")
    print("Scenario     : DDoS")
    print("Test network : 192.0.2.0/24")
    print("PF anchor    : cyber-ai")
    print("PF table     : cyber_ai_blocked")
    print()

    extractor = NetFlowFeatureExtractor()
    detector = AIDetector()
    guardian = GuardianBot()

    results = []

    for trial in range(1, TRIALS + 1):

        test_ip = f"{TEST_IP_BASE}{100 + trial}"

        print()
        print("-" * 72)
        print(f"TRIAL {trial}/{TRIALS}")
        print(f"PF TEST IP : {test_ip}")
        print("-" * 72)

        # --------------------------------------------------
        # 1. Generate existing simulated DDoS flow
        # --------------------------------------------------

        flow = create_ddos_flow()

        # --------------------------------------------------
        # 2. NetFlow feature extraction
        # --------------------------------------------------

        t0 = time.perf_counter()

        features = extractor.extract(flow)

        t1 = time.perf_counter()

        # --------------------------------------------------
        # 3. Actual Random Forest prediction
        # --------------------------------------------------

        ai_result = detector.detect(features)

        t2 = time.perf_counter()

        prediction = ai_result.get("attack", "Unknown")
        confidence = float(
            ai_result.get("confidence", 0.0)
        )

        # --------------------------------------------------
        # 4. Existing threat-score calculation
        # --------------------------------------------------

        score = calculate_simulation_score(
            features,
            prediction,
            confidence,
        )

        t3 = time.perf_counter()

        # --------------------------------------------------
        # 5. Guardian decision + actual PF enforcement
        #
        # The test IP is used ONLY as the controlled firewall
        # target. AI prediction/confidence/features remain
        # from the actual simulated DDoS flow.
        # --------------------------------------------------

        dna = SimpleNamespace(
            ip=test_ip,
            prediction=prediction,
            confidence=confidence,
            risk_score=score,
            features=features,
        )

        guardian_start = time.perf_counter()

        response = guardian.respond(dna)

        guardian_end = time.perf_counter()

        # --------------------------------------------------
        # 6. Independent PF verification
        # --------------------------------------------------

        verify_start = time.perf_counter()

        pf_verified = pf_table_contains(test_ip)

        verify_end = time.perf_counter()

        # --------------------------------------------------
        # 7. Cleanup
        # --------------------------------------------------

        cleanup_start = time.perf_counter()

        cleanup_verified = remove_test_ip(test_ip)

        cleanup_end = time.perf_counter()

        # --------------------------------------------------
        # Timing
        # --------------------------------------------------

        feature_ms = (t1 - t0) * 1000
        detection_ms = (t2 - t1) * 1000
        scoring_ms = (t3 - t2) * 1000
        guardian_pf_ms = (guardian_end - guardian_start) * 1000
        verification_ms = (verify_end - verify_start) * 1000

        total_ms = (guardian_end - t0) * 1000
        cleanup_ms = (cleanup_end - cleanup_start) * 1000

        enforced = bool(
            response.get("firewall_enforced", False)
        )

        firewall_status = response.get(
            "firewall_status",
            "UNKNOWN",
        )

        action = response.get(
            "action",
            "UNKNOWN",
        )

        result = {
            "trial": trial,
            "test_ip": test_ip,
            "ground_truth": flow.get(
                "ground_truth",
                "UNKNOWN",
            ),
            "prediction": prediction,
            "confidence_percent": confidence,
            "risk_score": score,
            "guardian_action": action,
            "firewall_enforced": enforced,
            "firewall_status": firewall_status,
            "pf_independent_verification": pf_verified,
            "cleanup_verified": cleanup_verified,
            "feature_extraction_ms": feature_ms,
            "rf_detection_ms": detection_ms,
            "threat_scoring_ms": scoring_ms,
            "guardian_pf_ms": guardian_pf_ms,
            "pf_verification_ms": verification_ms,
            "total_ai_to_pf_ms": total_ms,
            "cleanup_ms": cleanup_ms,
        }

        results.append(result)

        print(f"Ground truth       : {result['ground_truth']}")
        print(f"RF prediction      : {prediction}")
        print(f"RF confidence      : {confidence:.4f}%")
        print(f"Threat score       : {score:.2f}")
        print(f"Guardian action    : {action}")
        print(f"Firewall enforced  : {enforced}")
        print(f"Firewall status    : {firewall_status}")
        print(f"PF verified        : {pf_verified}")
        print(f"Cleanup verified   : {cleanup_verified}")
        print(f"RF detection time  : {detection_ms:.3f} ms")
        print(f"Guardian + PF time : {guardian_pf_ms:.3f} ms")
        print(f"Total response     : {total_ms:.3f} ms")

    # ======================================================
    # Aggregate metrics
    # ======================================================

    successful_enforcement = sum(
        1
        for r in results
        if r["firewall_enforced"]
    )

    successful_pf_verification = sum(
        1
        for r in results
        if r["pf_independent_verification"]
    )

    successful_cleanup = sum(
        1
        for r in results
        if r["cleanup_verified"]
    )

    blocking_actions = sum(
        1
        for r in results
        if r["guardian_action"] in {
            "BLOCK",
            "ISOLATE",
            "QUARANTINE",
        }
    )

    total_times = [
        r["total_ai_to_pf_ms"]
        for r in results
    ]

    guardian_times = [
        r["guardian_pf_ms"]
        for r in results
    ]

    verification_times = [
        r["pf_verification_ms"]
        for r in results
    ]

    import statistics

    metrics = {
        "experiment": "E4 Automated Threat Neutralization",
        "scenario": "DDoS",
        "trials": TRIALS,
        "test_network": "192.0.2.0/24",
        "pf_anchor": "cyber-ai",
        "pf_table": "cyber_ai_blocked",
        "successful_enforcement_trials": successful_enforcement,
        "enforcement_success_rate_percent": (
            successful_enforcement / TRIALS * 100
        ),
        "successful_pf_verification_trials": successful_pf_verification,
        "pf_verification_success_rate_percent": (
            successful_pf_verification / TRIALS * 100
        ),
        "successful_cleanup_trials": successful_cleanup,
        "cleanup_success_rate_percent": (
            successful_cleanup / TRIALS * 100
        ),
        "blocking_or_active_guardian_actions": blocking_actions,
        "active_action_rate_percent": (
            blocking_actions / TRIALS * 100
        ),
        "total_response_latency_ms": {
            "mean": statistics.mean(total_times),
            "median": statistics.median(total_times),
            "min": min(total_times),
            "max": max(total_times),
        },
        "guardian_pf_latency_ms": {
            "mean": statistics.mean(guardian_times),
            "median": statistics.median(guardian_times),
            "min": min(guardian_times),
            "max": max(guardian_times),
        },
        "pf_verification_latency_ms": {
            "mean": statistics.mean(verification_times),
            "median": statistics.median(verification_times),
            "min": min(verification_times),
            "max": max(verification_times),
        },
        "trials_detail": results,
        "limitations": [
            "The attack input is a synthetic DDoS flow.",
            "The experiment verifies PF table enforcement, not packet-level "
            "attack traffic blocking.",
            "The simulator ground truth is not used as the Random Forest "
            "prediction.",
            "The firewall target uses reserved RFC 5737 documentation "
            "addresses.",
        ],
    }

    # ======================================================
    # Save CSV
    # ======================================================

    with CSV_PATH.open(
        "w",
        newline="",
        encoding="utf-8",
    ) as handle:

        writer = csv.DictWriter(
            handle,
            fieldnames=results[0].keys(),
        )

        writer.writeheader()
        writer.writerows(results)

    # ======================================================
    # Save JSON
    # ======================================================

    with JSON_PATH.open(
        "w",
        encoding="utf-8",
    ) as handle:

        json.dump(
            metrics,
            handle,
            indent=2,
        )

    # ======================================================
    # Save human-readable report
    # ======================================================

    report = []

    report.append(
        "E4 — AUTOMATED THREAT NEUTRALIZATION\n"
    )
    report.append("=" * 72 + "\n\n")

    report.append(
        f"Scenario: DDoS\n"
        f"Trials: {TRIALS}\n"
        f"PF anchor: cyber-ai\n"
        f"PF table: cyber_ai_blocked\n"
        f"Test network: 192.0.2.0/24\n\n"
    )

    report.append(
        "RESULTS\n"
        "-------\n"
    )

    report.append(
        f"Active Guardian actions: "
        f"{blocking_actions}/{TRIALS} "
        f"({metrics['active_action_rate_percent']:.2f}%)\n"
    )

    report.append(
        f"Firewall enforcement: "
        f"{successful_enforcement}/{TRIALS} "
        f"({metrics['enforcement_success_rate_percent']:.2f}%)\n"
    )

    report.append(
        f"Independent PF verification: "
        f"{successful_pf_verification}/{TRIALS} "
        f"({metrics['pf_verification_success_rate_percent']:.2f}%)\n"
    )

    report.append(
        f"Cleanup verification: "
        f"{successful_cleanup}/{TRIALS} "
        f"({metrics['cleanup_success_rate_percent']:.2f}%)\n\n"
    )

    report.append(
        "TOTAL AI-TO-PF RESPONSE LATENCY (ms)\n"
    )

    total_latency = metrics[
        "total_response_latency_ms"
    ]

    report.append(
        f"Mean   : {total_latency['mean']:.3f}\n"
        f"Median : {total_latency['median']:.3f}\n"
        f"Min    : {total_latency['min']:.3f}\n"
        f"Max    : {total_latency['max']:.3f}\n\n"
    )

    report.append(
        "GUARDIAN + PF LATENCY (ms)\n"
    )

    guardian_latency = metrics[
        "guardian_pf_latency_ms"
    ]

    report.append(
        f"Mean   : {guardian_latency['mean']:.3f}\n"
        f"Median : {guardian_latency['median']:.3f}\n"
        f"Min    : {guardian_latency['min']:.3f}\n"
        f"Max    : {guardian_latency['max']:.3f}\n\n"
    )

    report.append(
        "TRIAL DETAILS\n"
        "-------------\n"
    )

    for r in results:

        report.append(
            f"Trial {r['trial']:02d}: "
            f"prediction={r['prediction']}, "
            f"confidence={r['confidence_percent']:.3f}%, "
            f"score={r['risk_score']:.2f}, "
            f"action={r['guardian_action']}, "
            f"enforced={r['firewall_enforced']}, "
            f"PF_verified={r['pf_independent_verification']}, "
            f"total_ms={r['total_ai_to_pf_ms']:.3f}, "
            f"cleanup={r['cleanup_verified']}\n"
        )

    report.append(
        "\nLIMITATIONS\n"
        "-----------\n"
        "1. The attack input is a synthetic DDoS flow.\n"
        "2. PF table enforcement was verified directly.\n"
        "3. Packet-level blocking of actual attack traffic was not "
        "measured in this experiment.\n"
        "4. Simulator ground truth was kept separate from the RF "
        "prediction.\n"
        "5. RFC 5737 documentation addresses were used for the PF "
        "test targets.\n"
    )

    TXT_PATH.write_text(
        "".join(report),
        encoding="utf-8",
    )

    print()
    print("=" * 72)
    print("E4 COMPLETE")
    print("=" * 72)
    print(
        f"Enforcement success : "
        f"{successful_enforcement}/{TRIALS}"
    )
    print(
        f"PF verification     : "
        f"{successful_pf_verification}/{TRIALS}"
    )
    print(
        f"Cleanup success     : "
        f"{successful_cleanup}/{TRIALS}"
    )
    print(
        f"Mean total latency  : "
        f"{total_latency['mean']:.3f} ms"
    )
    print()
    print(f"CSV  : {CSV_PATH}")
    print(f"JSON : {JSON_PATH}")
    print(f"TXT  : {TXT_PATH}")


if __name__ == "__main__":
    main()
