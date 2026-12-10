from fastapi.testclient import TestClient
from app.main import app
from app.models import Incident
from app.triage import analyze, redact

client = TestClient(app)


def test_healthz():
    assert client.get("/healthz").json() == {"status": "ok"}


def test_crashloop_detected():
    result = analyze(Incident(
        alertname="KubernetesPodCrashLooping",
        severity="critical",
        summary="CrashLoopBackOff",
        namespace="payments",
        pod="payments-api-abc",
    ))
    assert "Container restart loop" in result.signals
    assert result.suggested_severity == "critical"
    assert result.investigation_steps


def test_unknown_alert_has_safe_fallback():
    result = analyze(Incident(alertname="CustomSignal"))
    assert result.signals == ["Unclassified alert"]
    assert result.investigation_steps


def test_redaction_masks_bearer_token():
    value = redact("Authorization: Bearer abc123secret")
    assert "abc123secret" not in value
    assert "[REDACTED]" in value


def test_normalized_triage_endpoint():
    response = client.post("/triage", json={
        "alertname": "PodOOMKilled",
        "severity": "warning",
        "description": "Container OOMKilled",
    })
    assert response.status_code == 200
    assert "Memory exhaustion" in response.json()["signals"]


def test_alertmanager_webhook():
    response = client.post("/webhook/alertmanager", json={
        "receiver": "incident-triage",
        "status": "firing",
        "alerts": [{
            "status": "firing",
            "labels": {"alertname": "KubernetesPodPending", "severity": "warning", "namespace": "staging"},
            "annotations": {"summary": "Pod Pending: insufficient CPU"},
            "startsAt": "2026-12-10T10:00:00Z",
        }],
    })
    assert response.status_code == 200
    body = response.json()
    assert body["count"] == 1
    assert "Pod scheduling failure" in body["results"][0]["signals"]
