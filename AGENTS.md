# research-assistant

A strictly read-only Managed Deep Agents DevOps CI & CVE Triage Agent for GitHub repositories (`owner/repo`).

- `agent.py` defines the agent (`name="research-assistant"`, `model="google_genai:gemini-3.5-flash-lite"`). Do not rename `name` after deployment.
- `instructions.md` contains the system prompt, Slack-friendly formatting, and read-only guardrails.
- `tools/github_triage.py` implements the 5 read-only HTTP `GET` tools using Python stdlib `urllib.request`.
- `tests/test_github_triage.py` contains mocked stdlib `unittest` unit tests.
- `.env` stores secrets (never commit or print values).
- `sandbox/` is intentionally omitted to keep free-tier LangSmith deployments fast, lean, and strictly read-only.

## Tools

| Tool | Purpose |
| --- | --- |
| `get_github_file(owner, repo, path, ref="main")` | Read a file or directory from GitHub (auto-falls back to `default_branch` if `main` returns 404). |
| `get_github_actions_failure(owner, repo, run_id="")` | Fetch the latest failed GitHub Actions run (or `run_id`), failed jobs/steps, and failed job log tail. |
| `get_github_repo_alerts(owner, repo)` | Fetch open Dependabot and Code Scanning alerts (handles 403/404 gracefully). |
| `search_github_advisories(package_name, ecosystem="pip")` | Query GitHub Advisory Database (`npm`, `pip`, `go`, `cargo`, `maven`, `nuget`, `composer`, `rubygems`, `actions`). |
| `scan_github_repo_dependencies(owner, repo, ref="")` | Discover React/Node, Python/Go/Java/Rust manifests, Dockerfiles, K8s/Compose YAML, Helm, Terraform, and GitHub Actions workflows, flagging unpinned images/actions. |

## Environment (`.env`)

- Required for the model: your Gemini API key (already configured in WSL `.env`).
- Optional (recommended for private repos & alerts): `GITHUB_TOKEN` — use a fine-grained PAT with read-only permissions:
  - `Contents`: Read
  - `Actions`: Read
  - `Dependabot alerts`: Read
  - `Code scanning alerts`: Read

## Read-Only Guardrails

- All tools perform strictly read-only HTTP `GET` requests against `https://api.github.com`.
- Cross-origin redirects for Actions job logs strip the `Authorization` header so `GITHUB_TOKEN` is never leaked.
- The agent must never modify files, push commits, open PRs, or mutate clusters/infrastructure.

## Local WSL Commands

`mda` runs in WSL (`~/projects/research-assistant`) to avoid Windows `\\?\` PEP 508 path issues:

```bash
cd ~/projects/research-assistant
~/.local/bin/uv run python -m unittest discover -s tests -v
~/.local/bin/uv run mda build
~/.local/bin/uv run mda chat
```

## Free-Tier Deployment & Slack (When Ready)

Deploy to LangSmith Cloud (first serverless deployment is free; do **not** run `mda deploy` until explicitly ready):

```bash
cd ~/projects/research-assistant
~/.local/bin/uv run mda channels init slack
~/.local/bin/uv run mda channels setup
~/.local/bin/uv run mda deploy
```
