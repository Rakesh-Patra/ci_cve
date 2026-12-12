# ci_cve — DevOps CI & CVE Triage Agent

A strictly **read-only** [LangSmith Managed Agent](https://docs.langchain.com/langsmith/python/managed-deep-agents-quickstart) (`managed-deepagents==0.11.1`) powered by Gemini (`google_genai:gemini-3.5-flash-lite`) for triaging GitHub repositories (`owner/repo`):

- **CI Failure Triage:** Inspects failed GitHub Actions runs, jobs, steps, and failed job log tails to classify root causes (flaky test, build/dependency error, lint/config issue, runner timeout) and propose minimal fixes.
- **Full-Stack CVE & DevOps Scanning:** Scans frontend (React/Node.js), backend (Python/Go/Java/Rust), Docker (`Dockerfile`, Compose), Kubernetes manifests, Helm (`Chart.yaml`), Terraform (`*.tf`), and GitHub Actions workflows — flagging unpinned `:latest` images and non-SHA-pinned actions.
- **Security Alerts & Advisories:** Checks open Dependabot and Code Scanning alerts and queries the public GitHub Advisory Database (`CVE` / `GHSA`) across `npm`, `pip`, `go`, `cargo`, `maven`, `nuget`, `composer`, `rubygems`, and `actions`.
- **Strictly Read-Only:** Only performs HTTP `GET` requests via Python stdlib `urllib.request`. Never modifies files, pushes commits, opens PRs, or mutates clusters. Always outputs proposed diffs or commands for human approval.

> **Note:** Built as a **LangSmith Managed Agent** (`mda` CLI). It runs locally for free via `uv run mda chat` or `uv run mda dev`. Hosted deployment (`mda deploy`) requires a LangSmith Plus or Enterprise plan with Agent Server hosting.

---

## Project Structure

```text
ci_cve/
├── agent.py                   # define_deep_agent(...) entry point (name="research-assistant")
├── instructions.md            # System prompt, Slack-friendly format & read-only guardrails
├── identity.py                # Managed identity (auth.langsmith_api_key())
├── channels/
│   └── slack.py               # Optional Slack channel definition (used with mda deploy)
├── tools/
│   └── github_triage.py       # 5 strictly read-only GitHub REST API GET tools
├── tests/
│   └── test_github_triage.py  # Offline mocked stdlib unittest suite (8 tests)
├── pyproject.toml             # Dependencies (managed-deepagents==0.11.1)
├── uv.lock                    # Locked dependency versions
├── .env.example               # Template for required/optional environment variables
├── .gitignore                 # Excludes .env, .venv, .mda, and caches
└── AGENTS.md                  # Quick reference for coding agents
```

`sandbox/` is intentionally omitted so the agent stays lightweight and strictly read-only (no shell execution or container cold starts).

---

## Tools

| Tool | Purpose |
| --- | --- |
| `get_github_file(owner, repo, path, ref="main")` | Read a file or list a directory from GitHub (auto-falls back to `default_branch` if `main` returns 404). |
| `get_github_actions_failure(owner, repo, run_id="")` | Fetch the latest failed GitHub Actions run (or `run_id`), failed jobs/steps, and failed job log tail. Strips `Authorization` on cross-origin redirects. |
| `get_github_repo_alerts(owner, repo)` | Fetch open Dependabot and Code Scanning alerts (handles HTTP 403/404 gracefully). |
| `search_github_advisories(package_name, ecosystem="pip")` | Query GitHub Advisory Database (`npm`, `pip`, `go`, `cargo`, `maven`, `nuget`, `composer`, `rubygems`, `actions`) for CVE/GHSA IDs, severities, vulnerable ranges, and patched versions. |
| `scan_github_repo_dependencies(owner, repo, ref="")` | Discover manifests, lockfiles, Dockerfiles, Compose/K8s YAML, Helm, Terraform, and GitHub Actions workflows, flagging unpinned `:latest` images and non-SHA-pinned actions. |

---

## Prerequisites

- **Python 3.11+** (project configured for Python 3.14 via `uv`)
- **[`uv`](https://docs.astral.sh/uv/)** package manager
- **Google Gemini API key** (`GOOGLE_API_KEY`)
- **LangSmith API key** (`LANGSMITH_API_KEY`) — free Developer account works for local `mda chat` / `mda dev`
- *(Optional, recommended)* **GitHub fine-grained PAT** (`GITHUB_TOKEN`) — needed for private repos, Dependabot/Code Scanning alerts, and raising the API limit from 60 to 5,000 req/hr
- *(Windows users)* Run `mda` inside **WSL** to avoid Windows `\\?\` PEP 508 path issues.

---

## Setup

### 1. Clone and install dependencies

```bash
git clone https://github.com/Rakesh-Patra/ci_cve.git
cd ci_cve
uv sync
```

### 2. Configure environment variables

Copy `.env.example` to `.env` and fill in your keys (**never commit `.env`**):

```bash
cp .env.example .env
```

```env
LANGSMITH_API_KEY=your_langsmith_api_key_here
GOOGLE_API_KEY=your_google_gemini_api_key_here
GITHUB_TOKEN=your_github_fine_grained_pat_here
```

Recommended **read-only** fine-grained GitHub PAT permissions:
- `Contents`: **Read**
- `Actions`: **Read**
- `Dependabot alerts`: **Read**
- `Code scanning alerts`: **Read**

> **Tip:** Avoid duplicate keys in `.env` (for example, remove any empty `GOOGLE_API_KEY=` line if you add a real one below it).

---

## Run Tests & Build

```bash
# Offline unit tests (no API keys required)
uv run python -m unittest discover -s tests -v

# Compile the Managed Deep Agent app into .mda/build
uv run mda build
```

---

## Usage (Local — Free)

### Chat in the terminal

```bash
uv run mda chat
```

### Or open LangGraph Studio UI

```bash
uv run mda dev
```

### Example Prompts

- **Full-stack CVE & DevOps scan:**
  ```text
  Scan Rakesh-Patra/ebready for dependencies, Dockerfiles, Kubernetes manifests, and GitHub Actions workflows. Flag unpinned images/actions, check alerts, and look up CVEs for key packages.
  ```
- **CI failure triage:**
  ```text
  Triage the latest failed GitHub Actions run in owner/repo. Classify the root cause, cite the exact job, step, and log excerpt, and propose a minimal fix.
  ```
- **Package advisory lookup:**
  ```text
  Search GitHub Advisories for react in npm. Rank by severity and list vulnerable version ranges and first patched versions.
  ```

---

## Optional: Hosted Deployment & Slack Channel

This project already includes `channels/slack.py` for [LangSmith Managed Agents Slack integration](https://docs.langchain.com/langsmith/python/managed-deep-agents-quickstart).

- **Local (`mda chat` / `mda dev`):** Works on the free LangSmith Developer plan.
- **Hosted (`mda deploy` + managed Slack):** Requires a LangSmith **Plus or Enterprise** plan with Agent Server hosting:
  ```bash
  uv run mda deploy
  uv run mda channels setup
  ```

> **Note:** Don't change `name="research-assistant"` in `agent.py` after deploying, because it is the agent's persistent identifier.

---

## Security & Read-Only Guardrails

- All tools perform strictly HTTP `GET` requests against `https://api.github.com`.
- Cross-origin redirects (such as GitHub Actions job logs) strip the `Authorization` header so `GITHUB_TOKEN` is never leaked to external storage hosts.
- `.env`, `.env.*`, `.venv/`, `.mda/`, and Python caches are excluded via `.gitignore`.
- If you hit `GoogleRateLimitError` on the Gemini free tier, wait 30–60s or run a narrower single-step prompt; `agent.py` uses `google_genai:gemini-3.5-flash-lite` for better throughput.
