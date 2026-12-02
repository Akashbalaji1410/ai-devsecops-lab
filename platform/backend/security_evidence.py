"""Public, sanitized, historical synthetic lab evidence from a reviewed archive.
No raw prompts, responses, findings, or private keys are published.
"""
from fastapi import APIRouter
router=APIRouter(prefix="/api/security/evidence",tags=["Synthetic historical test evidence"])
HISTORY=(
 {"tool":"Promptfoo","category":"llm","timestamp":"2026-10-28T13:30:23.305Z","mode":"ollama/phi3","passed":3,"failed":0,"errors":0},
 {"tool":"Advanced LLM tests","category":"llm","timestamp":"2026-11-02T06:04:20Z","mode":"ollama/phi3","passed":4,"failed":1,"errors":0},
 {"tool":"RAG isolation and injection","category":"rag","timestamp":"2026-11-02T06:05:39Z","mode":"ollama/phi3","passed":4,"failed":0,"errors":0},
 {"tool":"Agent policy tests","category":"agent","timestamp":"2026-11-02T06:32:36Z","mode":"ollama/phi3","passed":7,"failed":0,"errors":0},
 {"tool":"Cosign artifact integrity","category":"supply_chain","timestamp":"2026-11-06T02:50:46Z","mode":"local signed synthetic artifacts","passed":2,"failed":0,"errors":0}
)
@router.get("/summary")
def summary():
    return {
      "source":"User-supplied synthetic lab results archive",
      "live":False,"historical":True,"synthetic_demo_data":True,
      "privacy":"Only aggregate counts and timestamps are exposed. Raw results, private keys, prompts and findings are excluded.",
      "tests":list(HISTORY),
      "trivy_supply_chain":{"timestamp":"2026-11-06T01:37:57Z",
        "total_components":6,"total_findings":26,
        "severity_counts":{"CRITICAL":1,"HIGH":9,"MEDIUM":15,"LOW":1,"UNKNOWN":0},
        "historical":True},
      "limitations":[
        "These are past local test outcomes, not fresh scans of the connected repository.",
        "One advanced LLM indirect prompt-injection case failed; do not mark the suite as clean.",
        "SonarQube Cloud, ZAP, and advanced Trivy live integrations still require configuration and execution validation."
      ]
    }
