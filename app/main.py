from fastapi import FastAPI, HTTPException
from app.llm import enrich
from app.models import Incident, TriageResponse
from app.triage import analyze, redact

app = FastAPI(
    title="AI SRE Incident Triage Assistant",
    version="0.1.0",
    description="Safety-first, advisory incident triage for SRE teams.",
)


@app.get("/healthz")
def healthz():
    return {"status": "ok"}


@app.post("/triage", response_model=TriageResponse)
def triage(incident: Incident):
    result = analyze(incident)
    return enrich(incident, result)


@app.post("/webhook/alertmanager")
def alertmanager_webhook(payload: dict):
    alerts = payload.get("alerts")
    if not isinstance(alerts, list):
        raise HTTPException(status_code=400, detail="Expected Alertmanager payload with an alerts array.")

    results = []
    for alert in alerts[:50]:
        if not isinstance(alert, dict):
            continue
        labels = alert.get("labels") or {}
        annotations = alert.get("annotations") or {}
        if not isinstance(labels, dict) or not isinstance(annotations, dict):
            continue
        incident = Incident(
            alertname=str(labels.get("alertname", "UnspecifiedAlert")),
            severity=str(labels.get("severity", "warning")),
            status=str(alert.get("status", payload.get("status", "firing"))),
            namespace=labels.get("namespace"),
            pod=labels.get("pod"),
            container=labels.get("container"),
            service=labels.get("service"),
            instance=labels.get("instance"),
            summary=str(annotations.get("summary", "")),
            description=str(annotations.get("description", "")),
            starts_at=alert.get("startsAt"),
            labels={str(k): str(v) for k, v in labels.items()},
            annotations={str(k): str(v) for k, v in annotations.items()},
        )
        results.append(enrich(incident, analyze(incident)).model_dump())
    return {"receiver": payload.get("receiver"), "results": results, "count": len(results)}
