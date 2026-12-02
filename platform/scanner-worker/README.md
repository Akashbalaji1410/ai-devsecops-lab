# Repository scanner worker

The worker accepts signed, bounded file snapshots from the FastAPI gateway. It checks the signature and timestamp before dispatching selected scanners.

Install Python and the dependencies in requirements.txt. Install Gitleaks, Trivy, Bandit, Grype, actionlint, and Syft in the worker environment as needed. Populate Grype's advisory database before running offline scans. Set SCANNER_WORKER_SHARED_SECRET in the worker environment to match the gateway.

```powershell
python -m pip install -r requirements.txt
python -m uvicorn scanner_worker.app:app --host 127.0.0.1 --port 8080
Invoke-RestMethod http://127.0.0.1:8080/health
```

The health endpoint reports available tools. A successful assessment also requires a valid signed request and any scanner data, such as the Grype database. For Docker, place verified Linux binaries in bin/ before building. Keep signing secrets out of Git.
