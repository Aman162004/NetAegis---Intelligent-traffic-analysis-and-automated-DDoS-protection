"""Repeatable oracle and regression checks added during scientific validation."""
from validation.experiment import detection_metrics
from validation.mathematics import run


def test_independent_offline_reference_oracles(tmp_path):
    checks = run(tmp_path, tmp_path)
    assert checks
    assert not [row for row in checks if row["status"] != "PASS"]


def test_window_metrics_handle_empty_labels_and_confusion_denominators():
    empty = detection_metrics([])
    assert empty["accuracy"] is None
    assert empty["false_positive_rate"] is None
    mixed = detection_metrics([
        {"ground_truth_attack": truth, "predicted_attack": prediction}
        for truth, prediction in [(True, True)] * 2 + [(True, False)] + [(False, True)] + [(False, False)] * 3
    ])
    assert (mixed["tp"], mixed["tn"], mixed["fp"], mixed["fn"]) == (2, 3, 1, 1)
    assert mixed["precision"] == mixed["recall"] == mixed["f1"] == 2 / 3
    assert mixed["false_positive_rate"] == 1 / 4
    assert mixed["false_negative_rate"] == 1 / 3


def test_timestamped_admin_signature_cannot_be_reused(tmp_path):
    import hashlib
    import hmac
    import time

    from fastapi.testclient import TestClient
    from main import create_app
    from validation.common import settings_for

    secret = "ephemeral-validation-secret"
    path = "/api/mitigation/dry-run"
    payload = b'{"source_ip":"192.0.2.5","risk_score":30,"confidence":0.1}'
    ts = str(time.time_ns() // 1_000_000)
    digest = hmac.new(secret.encode(), f"{ts}:POST:{path}:".encode() + payload, hashlib.sha256).hexdigest()
    headers = {"content-type": "application/json", "x-netaegis-timestamp": ts, "x-netaegis-signature": digest}
    with TestClient(create_app(settings_for(tmp_path, hmac_secret=secret))) as client:
        assert client.post(path, headers=headers, content=payload).status_code == 200
        response = client.post(path, headers=headers, content=payload)
        assert response.status_code == 401
        assert response.json()["detail"] == "Operator signature was already used"
