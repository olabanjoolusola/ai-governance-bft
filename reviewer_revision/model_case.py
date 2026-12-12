"""Scenario-based DSR assessment using a reproducibly trained synthetic model.

Unlike the small transport benchmark fixture, this case computes performance
and group disparity from a held-out synthetic population. It is not an expert
evaluation or legal/fair-lending assessment and uses no real personal data.
"""

import argparse
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import json

import httpx
import numpy as np
from sklearn.linear_model import LogisticRegression

from reviewer_revision.bootstrap import write_json
from reviewer_revision.checkpoints import verify_membership
from reviewer_revision.crypto import canonical, digest, b64
from reviewer_revision.harness import Deployment
from reviewer_revision.requests import make_request, sample_documents
from reviewer_revision.benchmark import to_csv


def synthetic_population(seed):
    rng = np.random.default_rng(seed)
    features = rng.normal(size=(4000, 3))
    groups = rng.integers(0, 2, size=len(features))
    labels = (features @ np.array([2.2, -1.4, .7]) + rng.normal(0, .45, len(features)) > 0).astype(int)
    return features, groups, labels


def train(seed):
    x, groups, labels = synthetic_population(seed)
    classifier = LogisticRegression(max_iter=1000, solver="lbfgs", random_state=seed)
    classifier.fit(x[:3000], labels[:3000])
    artifact = {"format": "demonstration-logistic-regression-v1", "feature_names": ["synthetic-income", "synthetic-burden", "synthetic-history"], "coefficients_ppm": np.rint(classifier.coef_[0] * 1_000_000).astype(int).tolist(), "intercept_ppm": int(round(classifier.intercept_[0] * 1_000_000)), "score_threshold_ppm": 0}
    dataset = {"seed": seed, "training_count": 3000, "held_out_count": 1000, "features_ppm": np.rint(x[3000:] * 1_000_000).astype(int).tolist(), "groups": groups[3000:].tolist(), "outcomes": labels[3000:].tolist()}
    return artifact, dataset


def measure(artifact, dataset):
    features = np.asarray(dataset["features_ppm"], dtype=np.int64)
    coefficients = np.asarray(artifact["coefficients_ppm"], dtype=np.int64)
    scores = features @ coefficients + artifact["intercept_ppm"] * 1_000_000
    yhat = scores >= artifact["score_threshold_ppm"] * 1_000_000
    y = np.asarray(dataset["outcomes"])
    groups = np.asarray(dataset["groups"])
    selection = [float(yhat[groups == index].mean()) for index in (0, 1)]
    return {
        "held_out_count": len(y), "accuracy_ppm": int(round((yhat == y).mean() * 1_000_000)),
        "group_counts": [int((groups == index).sum()) for index in (0, 1)],
        "positive_prediction_rate_ppm": [int(round(value * 1_000_000)) for value in selection],
        "demographic_parity_gap_ppm": int(round(abs(selection[0] - selection[1]) * 1_000_000)),
    }


def evidence_for(metrics, dataset):
    documents = sample_documents()
    documents["model_card"]["model_family"] = "Quantized logistic regression on synthetic data"
    documents["legal_review"]["notice"] = "Synthetic documentation flag; no lawyer or regulator performed a review."
    documents["dataset_statement"]["held_out_digest"] = digest(dataset)
    documents["validation_report"] = {"accuracy_ppm": metrics["accuracy_ppm"], "robustness_test_documented": True, "robustness_note": "Illustrative documentation flag only; no comprehensive robustness certification", "held_out_count": metrics["held_out_count"]}
    documents["responsible_ai_report"]["fairness_gap_ppm"] = metrics["demographic_parity_gap_ppm"]
    documents["responsible_ai_report"]["fairness_metric"] = "Absolute demographic parity gap on a synthetic holdout"
    documents["responsible_ai_report"]["human_oversight_note"] = "Illustrative documented procedure; no human review performed in this experiment."
    return documents


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--seed", type=int, default=20261211)
    parser.add_argument("--profiles", nargs="+", choices=["equal-quorum", "mandatory-quorum", "all-required"], default=["equal-quorum", "mandatory-quorum", "all-required"])
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    artifact, dataset = train(args.seed)
    metrics = measure(artifact, dataset)
    docs = evidence_for(metrics, dataset)
    assert metrics["accuracy_ppm"] >= 850_000 and metrics["demographic_parity_gap_ppm"] <= 100_000, metrics
    changed = deepcopy(artifact)
    changed["coefficients_ppm"] = [-value for value in artifact["coefficients_ppm"]]
    changed["intercept_ppm"] = -artifact["intercept_ppm"]
    poor_metrics = measure(changed, dataset)
    poor_docs = evidence_for(poor_metrics, dataset)
    write_json(output / "trained_artifact.json", artifact)
    write_json(output / "altered_artifact.json", changed)
    # These exact byte files, unlike the indented display JSON, are what the
    # requests and credentials commit to. They can be passed to --artifact.
    (output / "trained_artifact.bin").write_bytes(canonical(artifact))
    (output / "altered_artifact.bin").write_bytes(canonical(changed))
    write_json(output / "holdout_synthetic.json", dataset)
    write_json(output / "metrics.json", {"original": metrics, "altered": poor_metrics})
    results = []
    with TemporaryDirectory(prefix="governance-model-case-") as runtime, Deployment(Path(runtime)) as deployment, httpx.Client(timeout=30, trust_env=False) as client:
        for profile in args.profiles:
            with deployment.new_run("trained-" + profile, profile, via_proxy=False) as run:
                original = make_request(run.policy, profile + "-trained-model", (output / "trained_artifact.bin").read_bytes(), docs, ledger_id=run.trust["ledger_id"])
                altered = make_request(run.policy, profile + "-poor-model", (output / "altered_artifact.bin").read_bytes(), poor_docs, ledger_id=run.trust["ledger_id"], version="1.1.0")
                tampered = deepcopy(original)
                tampered["request_id"] = profile + "-wrong-bytes"
                tampered["artifact_b64"] = b64(canonical(changed))
                incomplete = deepcopy(docs)
                incomplete["legal_review"]["legal_basis_documented"] = False
                missing_legal = make_request(run.policy, profile + "-missing-review", canonical(artifact), incomplete, ledger_id=run.trust["ledger_id"], version="1.2.0")
                submitted = []
                for case, request, expected in (("trained_model_documentation", original, "approved"), ("recomputed_poor_model_validation", altered, "rejected" if profile == "all-required" else "approved"), ("wrong_deployment_bytes", tampered, "HTTP 400"), ("legal_documentation_negative", missing_legal, "approved" if profile == "equal-quorum" else "rejected")):
                    response = client.post(run.url + "/governance/submit", json=request)
                    result = response.json()
                    observed = result["status"] if response.status_code == 200 else f"HTTP {response.status_code}"
                    approvals = result.get("assessment", {}).get("approvals", [])
                    rejects = result.get("assessment", {}).get("rejections", [])
                    row = {"profile": profile, "case": case, "expected": expected, "observed": observed, "matched": expected == observed, "approvals": approvals, "rejections": rejects}
                    assert row["matched"], row
                    if case == "recomputed_poor_model_validation":
                        assert "industry" in rejects, row
                    if result.get("committed"):
                        submitted.append((request, result["credential"]))
                    results.append(row)
                    print(json.dumps(row), flush=True)
                export = run.export(client)
                checkpoint = run.anchor(client, export)
                for request, credential in submitted:
                    check = verify_membership(credential, export["blocks"], checkpoint, run.trust, run.policy, original_request=request)
                    assert check["valid"], check
                case_output = output / profile
                write_json(case_output / "trust.json", run.trust)
                write_json(case_output / "policy.json", run.policy)
                write_json(case_output / "ledger.json", export)
                write_json(case_output / "checkpoint.json", checkpoint)
                for index, (request, credential) in enumerate(submitted):
                    write_json(case_output / f"request-{index}.json", request)
                    write_json(case_output / f"credential-{index}.json", credential)
    write_json(output / "scenario_results.json", results)
    to_csv(output / "scenario_results.csv", [{**row, "approvals": ";".join(row["approvals"]), "rejections": ";".join(row["rejections"])} for row in results])
    summary = {"training_count": 3000, "held_out_count": 1000, "seed": args.seed, "profiles": args.profiles, "original_metrics": metrics, "altered_metrics": poor_metrics, "scenario_checks": len(results), "all_matched_expected": all(row["matched"] for row in results), "limitations": ["Synthetic population; no practitioners or real model data involved", "The optional industry quality rejection can be bypassed by three other approvals in equal and two-mandatory-role profiles; the all-required policy blocks it", "Rules inspect supplied reports; actual inference measurement here is independently reproducible but not mandatory in the core validator service"]}
    write_json(output / "summary.json", summary)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
