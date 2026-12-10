import re
from app.models import Incident, TriageResponse

SECRET_PATTERNS = [
    re.compile(r"(?i)(authorization\s*:\s*bearer\s+)[^\s,;]+"),
    re.compile(r"(?i)((?:api[_-]?key|secret|password|token)\s*[=:]\s*)[^\s,;]+"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
]

RULES = [
    (("crashloopbackoff", "crash loop", "back-off restarting"), "Container restart loop",
     "The container process is exiting repeatedly; inspect the previous container termination and startup dependencies.",
     ["Check previous container logs and termination reason.", "Inspect recent deployment/configuration changes.", "Verify startup probes and dependency availability."]),
    (("oomkilled", "out of memory", "oom kill"), "Memory exhaustion",
     "The container or node may be exceeding its memory limit or experiencing memory pressure.",
     ["Inspect container memory working set and limit.", "Review memory usage leading up to the restart.", "Check for recent traffic or workload changes."]),
    (("imagepullbackoff", "errimagepull", "image pull"), "Image retrieval failure",
     "The cluster may be unable to retrieve the requested image due to image name, tag, registry, or authentication issues.",
     ["Verify image repository and tag.", "Check registry reachability and image pull secrets.", "Inspect pod events for the precise registry error."]),
    (("pending", "unschedulable", "failedscheduling"), "Pod scheduling failure",
     "The scheduler may not find a node satisfying resource, affinity, taint, or topology constraints.",
     ["Inspect pod events and scheduler messages.", "Compare requested CPU/memory with allocatable capacity.", "Review node selectors, affinity, taints and tolerations."]),
    (("probe failed", "liveness probe", "readiness probe", "unhealthy"), "Health probe failure",
     "The application may be slow to start, unhealthy, or configured with an unsuitable probe.",
     ["Inspect probe path, port, timeout and thresholds.", "Check application startup and dependency latency.", "Compare probe failures with deploy and traffic changes."]),
    (("5xx", "http 500", "http 502", "http 503", "http 504"), "Elevated server errors",
     "The service or an upstream dependency may be failing requests.",
     ["Break down 5xx rate by route and upstream.", "Inspect application and ingress/load-balancer logs.", "Check dependency health and recent releases."]),
    (("latency", "high response time", "p99"), "Elevated request latency",
     "A service, dependency, queue, or resource bottleneck may be increasing request latency.",
     ["Compare p50, p95 and p99 latency by endpoint.", "Inspect saturation, queue depth and dependency timings.", "Correlate onset with traffic and deployment changes."]),
    (("cpu", "throttl"), "CPU pressure or throttling",
     "The workload may be CPU constrained or throttled by its configured limit.",
     ["Inspect CPU usage, throttling and request rate.", "Check node-level CPU contention.", "Review CPU requests/limits and recent workload changes."]),
    (("diskpressure", "no space left", "filesystem"), "Disk capacity pressure",
     "A node or workload filesystem may be close to capacity.",
     ["Check node filesystem and ephemeral-storage usage.", "Identify high-growth logs, caches or temporary files.", "Review eviction events and retention policies."]),
]


def redact(text: str) -> str:
    value = text[:12000]
    for pattern in SECRET_PATTERNS:
        value = pattern.sub(
            lambda match: (match.group(1) if match.lastindex else "") + "[REDACTED]",
            value,
        )
    return value


def analyze(incident: Incident) -> TriageResponse:
    haystack = " ".join([
        incident.alertname, incident.summary, incident.description,
        incident.namespace or "", incident.pod or "", incident.container or "",
        incident.service or "", incident.logs,
        " ".join(incident.labels.values()), " ".join(incident.annotations.values())
    ]).lower()

    signals: list[str] = []
    causes: list[str] = []
    steps: list[str] = []
    evidence: list[str] = []

    for keywords, signal, cause, actions in RULES:
        if any(keyword in haystack for keyword in keywords):
            signals.append(signal)
            causes.append(cause)
            steps.extend(actions)

    if not signals:
        signals.append("Unclassified alert")
        causes.append("The alert does not match the built-in symptom rules; inspect the source metric, alert expression and surrounding telemetry.")
        steps.extend([
            "Inspect the alert expression, metric labels and evaluation window.",
            "Compare service logs, metrics and traces around the alert start time.",
            "Check recent deployments, configuration changes and dependency health."
        ])

    if incident.summary:
        evidence.append(f"Alert summary: {redact(incident.summary)}")
    if incident.description:
        evidence.append(f"Alert description: {redact(incident.description)}")
    for key in ("namespace", "pod", "container", "service", "instance"):
        value = getattr(incident, key)
        if value:
            evidence.append(f"{key}: {value}")
    if incident.logs:
        evidence.append(f"Log excerpt (redacted): {redact(incident.logs)[:1000]}")

    severity = incident.severity.lower()
    if severity not in {"critical", "warning", "info"}:
        severity = "warning"
    if severity == "info" and any(s in signals for s in ("Memory exhaustion", "Container restart loop", "Disk capacity pressure")):
        severity = "warning"

    summary = f"{incident.alertname}: {', '.join(signals)}. Suggested severity: {severity}. "
    summary += "Validate the affected workload and correlate with recent changes before taking action."

    return TriageResponse(
        alertname=incident.alertname,
        suggested_severity=severity,
        signals=signals,
        likely_causes=causes,
        investigation_steps=list(dict.fromkeys(steps)),
        evidence=evidence,
        incident_summary=summary,
    )
