# AI DevSecOps Lab

This project combines a React portfolio, a FastAPI assessment gateway, and an isolated repository scanner. It also retains the original CI and risk-correlation labs.

[Open the live project walkthrough](https://jaibalaji-portfolio.vercel.app/#project-documentation)

## What it does

- **GitHub repository scanning.** The gateway checks the GitHub session and repository access before sending a signed snapshot of up to 12 eligible files to the worker. Scanners run in batches of up to three. The current portfolio offers Gitleaks, Trivy, Bandit, Grype, actionlint, and Syft.
- **Hosted synthetic assessment.** Run bundled presets or submit labeled synthetic files and text. Results identify simulations, server-side checks, and imported reports. Exports include JSON, Executive PDF, and Detailed PDF.
- **AI staging lab.** The browser can run synthetic model and policy checks against a separately configured staging adapter.
- **Connected Executive PDF.** The gateway verifies the signed scan results, the GitHub account, and current repository access before rendering the report.

Scanner readiness indicates that a tool is available. Review each engine's result and coverage after a scan. Repository scans cover the selected snapshot. Git history and container images are outside that flow. Syft inventories packages.

## Repository layout

| Path | Contents |
| --- | --- |
| [platform/web](platform/web) | React/Vite UI, architecture diagram, and walkthrough video |
| [platform/backend](platform/backend) | FastAPI routes, GitHub integration, quota, and reports |
| [platform/scanner-worker](platform/scanner-worker) | Isolated FastAPI worker and scanner adapters |
| [platform/ai-staging-adapter](platform/ai-staging-adapter) | Synthetic-only staging adapter for local model and policy checks |
| [platform/vercel.json](platform/vercel.json) | Vercel service and routing configuration |
| [scripts](scripts), [tests](tests), [.github/workflows](.github/workflows) | Existing CI labs and tests |

## Run the platform locally

From the repository root, use separate terminals for the web app and API.

```powershell
Set-Location platform/web
npm ci
npm run dev
```

```powershell
Set-Location platform/backend
python -m pip install -r requirements.txt
python -m uvicorn extended_app:app --host 127.0.0.1 --port 8000
```

For hosted mode in local development, set VITE_HOSTED_BACKEND=1 before starting Vite. Vite proxies /api to the local FastAPI service. Set a local REPORT_SIGNING_KEY of at least 32 characters in the FastAPI terminal to enable hosted reports. The staging adapter runs separately with its own environment and local Ollama instance.

See the [worker setup](platform/scanner-worker/README.md) for runtime dependencies and health checks.

## Deployment configuration

- Keep GitHub App credentials, the report signing key, Redis credentials, and the worker signing secret in server-side environment settings.
- Configure the worker origin and matching signing secret on both sides. Allow only the intended AI staging origin in the AI Lab's browser policy when enabling that path.
- Deploy the Vercel multi-service app from `platform/`. The scanner worker runs separately.
- Use only authorized repositories and synthetic AI inputs. The root lab contains intentionally insecure examples for scanner validation.
