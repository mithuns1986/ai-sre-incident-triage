# AI SRE Incident Triage Assistant

An open-source, safety-first incident triage service for SRE and platform teams. It accepts Alertmanager-style webhook payloads, extracts alert context, detects common Kubernetes/application symptoms, and returns an evidence-led triage report with suggested investigation steps.

**This is an assistant, not an autonomous remediation bot.** It never executes kubectl, AWS, shell, or production changes. LLM enrichment is optional and disabled by default.

## What it does

- Accepts a Prometheus Alertmanager webhook at `POST /webhook/alertmanager`.
- Also accepts a normalized incident at `POST /triage`.
- Normalizes labels, annotations, status, timestamps and limited log excerpts.
- Detects common signals: CrashLoopBackOff, OOMKilled, Pending pods, ImagePullBackOff, probe failures, elevated 5xx, latency, CPU/memory pressure and disk pressure.
- Produces a severity suggestion, likely causes, investigation steps, evidence and a concise incident summary.
- Redacts common secret patterns before optional LLM enrichment.
- Exposes `/healthz` and OpenAPI docs.

## Architecture

```mermaid
flowchart LR
  A[Prometheus] --> B[Alertmanager]
  B -->|Webhook| C[FastAPI service]
  D[Engineer / API client] -->|POST /triage| C
  C --> E[Normalizer + redaction]
  E --> F[Rule-based signal analysis]
  F --> G{LLM enabled?}
  G -->|No| H[Deterministic triage report]
  G -->|Yes| I[Optional LLM enrichment]
  I --> J[Validated JSON response]
  H --> J
  J --> K[Engineer reviews recommendations]
```

## Quick start (local)

Requires Python 3.11+.

```bash
git clone https://github.com/mithuns1986/ai-sre-incident-triage.git
cd ai-sre-incident-triage
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\\Scripts\\activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Try the sample alert:

```bash
curl -sS http://localhost:8000/triage \
  -H 'Content-Type: application/json' \
  --data-binary @examples/crashloop-alert.json
```

OpenAPI docs: http://localhost:8000/docs

## Run with Docker Compose

```bash
docker compose up --build
```

The API is exposed on port 8000. The current Compose file starts the triage API only. The files under `observability/` are configuration examples, not a complete Prometheus/Alertmanager stack yet. You can test the Alertmanager-compatible webhook immediately with the sample payload below.

## API

### `POST /triage`

Accepts a normalized incident object:

```json
{
  "alertname": "KubernetesPodCrashLooping",
  "severity": "critical",
  "namespace": "payments",
  "pod": "payments-api-7f8d9c",
  "container": "api",
  "summary": "Container is repeatedly restarting",
  "description": "CrashLoopBackOff observed for 10 minutes",
  "logs": "Error: connection pool exhausted"
}
```

### `POST /webhook/alertmanager`

Accepts the standard Alertmanager envelope with `alerts[]`, `labels`, `annotations`, `startsAt`, and `status`. Each alert receives its own triage result.

Test the webhook with the included sample:

```bash
curl -sS http://localhost:8000/webhook/alertmanager \\
  -H 'Content-Type: application/json' \\
  --data-binary @examples/alertmanager-crashloop-webhook.json
```

PowerShell:

```powershell
Invoke-RestMethod -Method Post -Uri http://localhost:8000/webhook/alertmanager -ContentType 'application/json' -InFile .\\examples\\alertmanager-crashloop-webhook.json
```

### Example response

The response includes `suggested_severity`, `signals`, `likely_causes`, `investigation_steps`, `evidence`, `incident_summary`, and `llm_enriched`. Severity and causes are suggestions; an on-call engineer owns incident classification and action.

## Optional LLM enrichment

The deterministic rules work without an LLM. To enable enrichment, configure an OpenAI-compatible chat completions endpoint:

```bash
export LLM_ENABLED=true
export LLM_API_URL=https://api.openai.com/v1/chat/completions
export LLM_API_KEY=replace_me
export LLM_MODEL=replace_with_a_supported_model
export LLM_SEND_LOGS=false
```

The service sends a minimal, redacted incident context. Logs are excluded unless `LLM_SEND_LOGS=true`. Do not send regulated, customer, credential, or otherwise sensitive data to an external model unless your organization's policies explicitly allow it. Use a private model endpoint where required.

## Safety and limitations

- No production remediation, shell execution, cloud API calls, or Kubernetes API access.
- LLM output is advisory and parsed defensively; deterministic findings remain the baseline.
- Secret redaction is best-effort, not a guarantee. Avoid submitting secrets in the first place.
- This starter uses rule-based heuristics, not trained anomaly detection.
- Tune severity mappings and runbooks to your service architecture and on-call policy.
- Add authentication, authorization, rate limiting, TLS termination and audit logging before exposing it beyond a trusted network.
- Do not use sample rules as a substitute for SLOs, paging policy or incident command.

## Development

```bash
pip install -r requirements-dev.txt
pytest -q
```

## Roadmap

- [x] Alertmanager-compatible webhook
- [x] Rule-based signal detection and triage
- [x] Optional LLM enrichment with redaction
- [x] Docker Compose demo
- [x] Unit tests and CI
- [ ] Service-specific runbook retrieval (RAG)
- [ ] Historical incident feedback loop and evaluation dataset
- [ ] SLO-aware prioritization and alert grouping

## License

MIT — see [LICENSE](LICENSE).
