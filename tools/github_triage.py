"""Strictly read-only GitHub CI & CVE triage tools using stdlib urllib."""

from __future__ import annotations

import base64
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

GITHUB_API_BASE = "https://api.github.com"
REQUEST_TIMEOUT_SECONDS = 20
MAX_FILE_CHARS = 50_000
MAX_LOG_LINES = 120
MAX_LOG_CHARS = 12_000
MAX_SCAN_FILES = 25

ECOSYSTEM_ALIASES = {
    "py": "pip",
    "pypi": "pip",
    "python": "pip",
    "node": "npm",
    "nodejs": "npm",
    "react": "npm",
    "js": "npm",
    "javascript": "npm",
    "ts": "npm",
    "typescript": "npm",
    "golang": "go",
    "rust": "cargo",
    "crates": "cargo",
    "dotnet": "nuget",
    "ruby": "rubygems",
    "php": "composer",
    "java": "maven",
    "github-actions": "actions",
    "github_actions": "actions",
}


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevent urllib from automatically forwarding Authorization headers."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _github_headers(accept: str = "application/vnd.github+json") -> dict[str, str]:
    headers = {
        "Accept": accept,
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "mda-devops-triage-agent",
    }
    token = os.getenv("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _format_http_error(exc: urllib.error.HTTPError, path: str) -> str:
    body = exc.read().decode("utf-8", errors="replace")
    detail = ""
    try:
        payload = json.loads(body)
        if isinstance(payload, dict) and payload.get("message"):
            detail = str(payload["message"])
    except json.JSONDecodeError:
        detail = body[:300].strip()

    token = os.getenv("GITHUB_TOKEN", "").strip()
    hint = ""
    if exc.code == 403 and "rate limit" in detail.lower():
        hint = " Set GITHUB_TOKEN in .env to increase GitHub API rate limits."
    elif exc.code in (401, 403) and not token:
        hint = " Endpoint may require authentication; set GITHUB_TOKEN in .env."

    return f"GitHub API HTTP {exc.code} for {path}: {detail or exc.reason}.{hint}"


def _github_get(path: str) -> tuple[Any | None, int | None, str | None]:
    """Perform a read-only GET request against the GitHub REST API.

    Returns a tuple of ``(parsed_json, status_code, error_message)``.
    """
    url = f"{GITHUB_API_BASE}{path}"
    request = urllib.request.Request(url, headers=_github_headers(), method="GET")
    try:
        with urllib.request.urlopen(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
            raw = response.read().decode("utf-8", errors="replace")
            return json.loads(raw), response.status, None
    except urllib.error.HTTPError as exc:
        return None, exc.code, _format_http_error(exc, path)
    except urllib.error.URLError as exc:
        return None, None, f"Network error calling GitHub API {path}: {exc.reason}"
    except (TimeoutError, json.JSONDecodeError) as exc:
        return None, None, f"Error reading GitHub API response for {path}: {exc}"


def _github_get_text(path: str) -> tuple[str | None, int | None, str | None]:
    """Perform a read-only GET for plain-text endpoints such as Actions job logs.

    Strips ``Authorization`` headers when following cross-origin redirects so
    ``GITHUB_TOKEN`` is never sent to external blob storage URLs.
    """
    url = f"{GITHUB_API_BASE}{path}"
    opener = urllib.request.build_opener(_NoRedirectHandler())
    request = urllib.request.Request(url, headers=_github_headers("*/*"), method="GET")
    try:
        with opener.open(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
            return response.read().decode("utf-8", errors="replace"), response.status, None
    except urllib.error.HTTPError as exc:
        if exc.code in (301, 302, 303, 307, 308):
            redirect_url = exc.headers.get("Location") if exc.headers else None
            if not redirect_url:
                return None, exc.code, f"Redirect without Location header for {path}."
            parsed = urllib.parse.urlparse(redirect_url)
            if parsed.scheme != "https":
                return None, exc.code, f"Refusing non-HTTPS redirect for {path}."
            redirect_headers = {"User-Agent": "mda-devops-triage-agent"}
            if parsed.netloc.lower() == "api.github.com":
                redirect_headers = _github_headers("*/*")
            redirect_req = urllib.request.Request(
                redirect_url,
                headers=redirect_headers,
                method="GET",
            )
            try:
                with urllib.request.urlopen(
                    redirect_req, timeout=REQUEST_TIMEOUT_SECONDS
                ) as redir_resp:
                    return redir_resp.read().decode("utf-8", errors="replace"), redir_resp.status, None
            except urllib.error.HTTPError as redir_exc:
                return None, redir_exc.code, _format_http_error(redir_exc, path)
            except (urllib.error.URLError, TimeoutError) as redir_exc:
                return None, None, f"Error downloading redirected log for {path}: {redir_exc}"
        return None, exc.code, _format_http_error(exc, path)
    except (urllib.error.URLError, TimeoutError) as exc:
        return None, None, f"Network error calling GitHub API {path}: {exc}"


def _resolve_default_branch(owner_q: str, repo_q: str) -> str | None:
    repo_data, _, error = _github_get(f"/repos/{owner_q}/{repo_q}")
    if error or not isinstance(repo_data, dict):
        return None
    branch = repo_data.get("default_branch")
    return str(branch) if branch else None


def _extract_log_tail(raw_log: str) -> str:
    """Extract the most useful tail of a GitHub Actions job log."""
    lines = raw_log.splitlines()
    if len(lines) > MAX_LOG_LINES:
        lines = lines[-MAX_LOG_LINES:]
    tail = "\n".join(lines)
    if len(tail) > MAX_LOG_CHARS:
        tail = tail[-MAX_LOG_CHARS:]
    return tail


def get_github_file(owner: str, repo: str, path: str, ref: str = "main") -> str:
    """Fetch a file (or list a directory) from a GitHub repository.

    Useful for reading manifests, lockfiles (``requirements.txt``,
    ``pyproject.toml``, ``package.json``, ``package-lock.json``), ``Dockerfile``,
    Kubernetes YAML, Terraform, and GitHub Actions workflow files. Automatically
    retries with the repository's default branch if ``ref="main"`` returns 404.
    """
    owner_q = urllib.parse.quote(owner.strip(), safe="")
    repo_q = urllib.parse.quote(repo.strip(), safe="")
    path_q = urllib.parse.quote(path.strip().lstrip("/"), safe="/")
    resolved_ref = ref.strip() or "main"
    ref_q = urllib.parse.quote(resolved_ref, safe="")

    data, status, error = _github_get(f"/repos/{owner_q}/{repo_q}/contents/{path_q}?ref={ref_q}")
    if error and status == 404 and resolved_ref == "main":
        default_branch = _resolve_default_branch(owner_q, repo_q)
        if default_branch and default_branch != "main":
            resolved_ref = default_branch
            ref_q = urllib.parse.quote(resolved_ref, safe="")
            data, _, error = _github_get(
                f"/repos/{owner_q}/{repo_q}/contents/{path_q}?ref={ref_q}"
            )
    if error:
        return error

    if isinstance(data, list):
        entries = [
            {
                "name": item.get("name"),
                "type": item.get("type"),
                "path": item.get("path"),
                "size": item.get("size"),
            }
            for item in data
            if isinstance(item, dict)
        ]
        return json.dumps(
            {
                "owner": owner,
                "repo": repo,
                "ref": resolved_ref,
                "path": path,
                "type": "directory",
                "entries": entries,
            },
            indent=2,
        )

    if not isinstance(data, dict):
        return f"Unexpected GitHub API response for {owner}/{repo}:{path}."

    encoding = data.get("encoding")
    raw_content = data.get("content", "")
    if encoding == "base64" and isinstance(raw_content, str):
        decoded = base64.b64decode(raw_content).decode("utf-8", errors="replace")
    else:
        return (
            f"File {path} in {owner}/{repo}@{resolved_ref} could not be decoded inline "
            f"(encoding={encoding!r}, size={data.get('size')}). "
            f"URL: {data.get('html_url', '')}"
        )

    truncated = False
    if len(decoded) > MAX_FILE_CHARS:
        decoded = decoded[:MAX_FILE_CHARS]
        truncated = True

    header = (
        f"File: {owner}/{repo}/{data.get('path', path)} (ref={resolved_ref}, "
        f"size={data.get('size')} bytes)\n"
        f"URL: {data.get('html_url', '')}\n"
    )
    if truncated:
        header += f"[TRUNCATED to first {MAX_FILE_CHARS} characters]\n"
    return f"{header}\n{decoded}"


def _fetch_raw_file_content(owner_q: str, repo_q: str, path: str, ref: str) -> str | None:
    path_q = urllib.parse.quote(path.lstrip("/"), safe="/")
    ref_q = urllib.parse.quote(ref, safe="")
    data, _, error = _github_get(f"/repos/{owner_q}/{repo_q}/contents/{path_q}?ref={ref_q}")
    if error or not isinstance(data, dict):
        return None
    if data.get("encoding") == "base64" and isinstance(data.get("content"), str):
        return base64.b64decode(data["content"]).decode("utf-8", errors="replace")
    return None


def get_github_actions_failure(owner: str, repo: str, run_id: str = "") -> str:
    """Fetch a failed GitHub Actions workflow run, its failed jobs/steps, and log tail.

    If ``run_id`` is empty, fetches the latest failed run in the repository.
    """
    owner_q = urllib.parse.quote(owner.strip(), safe="")
    repo_q = urllib.parse.quote(repo.strip(), safe="")
    run_id_clean = str(run_id).strip()

    if run_id_clean:
        run_id_q = urllib.parse.quote(run_id_clean, safe="")
        run_data, _, error = _github_get(f"/repos/{owner_q}/{repo_q}/actions/runs/{run_id_q}")
        if error:
            return error
        target_run = run_data if isinstance(run_data, dict) else None
    else:
        runs_data, _, error = _github_get(
            f"/repos/{owner_q}/{repo_q}/actions/runs?status=failure&per_page=5"
        )
        if error:
            return error
        workflow_runs = runs_data.get("workflow_runs", []) if isinstance(runs_data, dict) else []
        if not workflow_runs:
            return f"No failed GitHub Actions workflow runs found for {owner}/{repo}."
        target_run = workflow_runs[0]

    if not target_run or "id" not in target_run:
        return f"Could not resolve a workflow run for {owner}/{repo}."

    resolved_id = target_run["id"]
    jobs_data, _, jobs_error = _github_get(
        f"/repos/{owner_q}/{repo_q}/actions/runs/{resolved_id}/jobs?per_page=50"
    )
    if jobs_error:
        return json.dumps(
            {
                "run": _summarize_run(target_run),
                "jobs_error": jobs_error,
            },
            indent=2,
        )

    jobs = jobs_data.get("jobs", []) if isinstance(jobs_data, dict) else []
    failed_conclusions = {"failure", "timed_out", "cancelled", "action_required"}
    failed_jobs = []
    for job in jobs:
        if isinstance(job, dict) and job.get("conclusion") in failed_conclusions:
            summary = _summarize_job(job)
            job_id = job.get("id")
            if job_id and len(failed_jobs) < 3:
                log_text, _, log_error = _github_get_text(
                    f"/repos/{owner_q}/{repo_q}/actions/jobs/{job_id}/logs"
                )
                if log_text:
                    summary["log_tail"] = _extract_log_tail(log_text)
                elif log_error:
                    summary["log_error"] = log_error
            failed_jobs.append(summary)

    result: dict[str, Any] = {
        "run": _summarize_run(target_run),
        "total_jobs": len(jobs),
        "failed_jobs": failed_jobs,
    }
    if not failed_jobs:
        result["all_jobs"] = [_summarize_job(job) for job in jobs[:20] if isinstance(job, dict)]
    return json.dumps(result, indent=2)


def _summarize_run(run: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": run.get("id"),
        "name": run.get("name"),
        "display_title": run.get("display_title"),
        "head_branch": run.get("head_branch"),
        "head_sha": run.get("head_sha"),
        "event": run.get("event"),
        "status": run.get("status"),
        "conclusion": run.get("conclusion"),
        "run_attempt": run.get("run_attempt"),
        "created_at": run.get("created_at"),
        "updated_at": run.get("updated_at"),
        "html_url": run.get("html_url"),
    }


def _summarize_job(job: dict[str, Any]) -> dict[str, Any]:
    steps = [
        {
            "number": step.get("number"),
            "name": step.get("name"),
            "status": step.get("status"),
            "conclusion": step.get("conclusion"),
        }
        for step in (job.get("steps") or [])
        if isinstance(step, dict)
    ]
    return {
        "id": job.get("id"),
        "name": job.get("name"),
        "status": job.get("status"),
        "conclusion": job.get("conclusion"),
        "runner_name": job.get("runner_name"),
        "started_at": job.get("started_at"),
        "completed_at": job.get("completed_at"),
        "html_url": job.get("html_url"),
        "steps": steps,
    }


def get_github_repo_alerts(owner: str, repo: str) -> str:
    """Fetch open Dependabot and Code Scanning alerts for a GitHub repository.

    Handles HTTP 403 and 404 gracefully when security features are disabled or
    the request is unauthenticated.
    """
    owner_q = urllib.parse.quote(owner.strip(), safe="")
    repo_q = urllib.parse.quote(repo.strip(), safe="")

    result: dict[str, Any] = {
        "repository": f"{owner}/{repo}",
        "dependabot_alerts": _fetch_dependabot_alerts(owner_q, repo_q),
        "code_scanning_alerts": _fetch_code_scanning_alerts(owner_q, repo_q),
    }
    return json.dumps(result, indent=2)


def _fetch_dependabot_alerts(owner_q: str, repo_q: str) -> dict[str, Any]:
    data, status, error = _github_get(
        f"/repos/{owner_q}/{repo_q}/dependabot/alerts?state=open&per_page=50"
    )
    if error:
        note = ""
        if status in (403, 404):
            note = (
                "Dependabot alerts are disabled, unavailable, or require a "
                "GITHUB_TOKEN with dependabot/security_events read access."
            )
        return {"status": "unavailable", "http_status": status, "message": note or error, "alerts": []}

    alerts = []
    for item in data if isinstance(data, list) else []:
        if not isinstance(item, dict):
            continue
        advisory = item.get("security_advisory") or {}
        vuln = item.get("security_vulnerability") or {}
        pkg = vuln.get("package") or {}
        patched = vuln.get("first_patched_version") or {}
        alerts.append(
            {
                "number": item.get("number"),
                "state": item.get("state"),
                "severity": advisory.get("severity") or vuln.get("severity"),
                "ghsa_id": advisory.get("ghsa_id"),
                "cve_id": advisory.get("cve_id"),
                "summary": advisory.get("summary"),
                "ecosystem": pkg.get("ecosystem"),
                "package": pkg.get("name"),
                "vulnerable_version_range": vuln.get("vulnerable_version_range"),
                "first_patched_version": patched.get("identifier"),
                "manifest_path": (item.get("dependency") or {}).get("manifest_path"),
                "html_url": item.get("html_url"),
            }
        )
    return {"status": "ok", "count": len(alerts), "alerts": alerts}


def _fetch_code_scanning_alerts(owner_q: str, repo_q: str) -> dict[str, Any]:
    data, status, error = _github_get(
        f"/repos/{owner_q}/{repo_q}/code-scanning/alerts?state=open&per_page=50"
    )
    if error:
        note = ""
        if status in (403, 404):
            note = (
                "Code scanning alerts are disabled, unavailable, or require a "
                "GITHUB_TOKEN with security_events read access."
            )
        return {"status": "unavailable", "http_status": status, "message": note or error, "alerts": []}

    alerts = []
    for item in data if isinstance(data, list) else []:
        if not isinstance(item, dict):
            continue
        rule = item.get("rule") or {}
        tool = item.get("tool") or {}
        instance = item.get("most_recent_instance") or {}
        location = instance.get("location") or {}
        alerts.append(
            {
                "number": item.get("number"),
                "state": item.get("state"),
                "severity": rule.get("security_severity_level") or rule.get("severity"),
                "rule_id": rule.get("id"),
                "description": rule.get("description"),
                "tool": tool.get("name"),
                "path": location.get("path"),
                "start_line": location.get("start_line"),
                "html_url": item.get("html_url"),
            }
        )
    return {"status": "ok", "count": len(alerts), "alerts": alerts}


def search_github_advisories(package_name: str, ecosystem: str = "pip") -> str:
    """Query the public GitHub Advisory Database for a package.

    Supports ecosystems such as ``npm`` (React/Node.js), ``pip`` (Python),
    ``go``, ``cargo``, ``maven``, ``nuget``, ``composer``, ``rubygems``, and
    ``actions``. Returns CVE IDs, GHSA IDs, severities, vulnerable version
    ranges, and first patched versions.
    """
    pkg_q = urllib.parse.quote(package_name.strip(), safe="")
    raw_eco = (ecosystem.strip() or "pip").lower()
    normalized_eco = ECOSYSTEM_ALIASES.get(raw_eco, raw_eco)
    eco_q = urllib.parse.quote(normalized_eco, safe="")

    data, _, error = _github_get(f"/advisories?ecosystem={eco_q}&affects={pkg_q}&per_page=20")
    if error:
        return error

    if not isinstance(data, list):
        return f"Unexpected advisory response for {package_name} ({normalized_eco})."

    advisories = []
    for item in data:
        if not isinstance(item, dict):
            continue
        vulns = []
        for vuln in item.get("vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            pkg = vuln.get("package") or {}
            patched = vuln.get("first_patched_version")
            if isinstance(patched, dict):
                patched = patched.get("identifier")
            vulns.append(
                {
                    "ecosystem": pkg.get("ecosystem"),
                    "package": pkg.get("name"),
                    "vulnerable_version_range": vuln.get("vulnerable_version_range"),
                    "first_patched_version": patched,
                }
            )
        advisories.append(
            {
                "ghsa_id": item.get("ghsa_id"),
                "cve_id": item.get("cve_id"),
                "severity": item.get("severity"),
                "summary": item.get("summary"),
                "published_at": item.get("published_at"),
                "html_url": item.get("html_url"),
                "vulnerabilities": vulns,
            }
        )

    return json.dumps(
        {
            "package": package_name,
            "ecosystem": normalized_eco,
            "count": len(advisories),
            "advisories": advisories,
        },
        indent=2,
    )


def _classify_manifest_path(path: str) -> str | None:
    lower = path.lower()
    basename = lower.rsplit("/", 1)[-1]
    if basename in ("package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml"):
        return "node_frontend_backend"
    if basename in ("pyproject.toml", "pipfile", "pipfile.lock", "poetry.lock", "setup.py") or (
        basename.startswith("requirements") and basename.endswith(".txt")
    ):
        return "python"
    if basename in ("go.mod", "go.sum"):
        return "go"
    if basename in ("pom.xml", "build.gradle", "build.gradle.kts"):
        return "java"
    if basename in ("cargo.toml", "cargo.lock"):
        return "rust"
    if basename == "dockerfile" or basename.startswith("dockerfile.") or basename.endswith(".dockerfile"):
        return "docker"
    if basename.startswith(("docker-compose", "compose")) and basename.endswith((".yml", ".yaml")):
        return "docker_compose"
    if lower.startswith(".github/workflows/") and lower.endswith((".yml", ".yaml")):
        return "github_actions"
    if basename == "chart.yaml":
        return "helm"
    if basename.endswith(".tf"):
        return "terraform"
    if lower.endswith((".yml", ".yaml")) and any(
        hint in lower for hint in ("k8s/", "kubernetes/", "manifests/", "deploy/", "helm/", "charts/")
    ):
        return "kubernetes"
    return None


def _is_mutable_image_tag(image: str) -> bool:
    image_clean = image.strip().strip('"').strip("'")
    if not image_clean or image_clean.startswith("$") or image_clean == "scratch":
        return False
    if "@sha256:" in image_clean:
        return False
    last_segment = image_clean.rsplit("/", 1)[-1]
    if ":" not in last_segment:
        return True
    tag = last_segment.rsplit(":", 1)[-1]
    return tag.lower() in ("latest", "stable", "edge", "main", "master")


def _extract_package_json_summary(content: str) -> dict[str, Any]:
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return {"error": "invalid JSON"}
    if not isinstance(data, dict):
        return {"error": "unexpected package.json structure"}
    summary: dict[str, Any] = {}
    if isinstance(data.get("engines"), dict):
        summary["engines"] = data["engines"]
    for key in ("dependencies", "devDependencies"):
        deps = data.get(key)
        if isinstance(deps, dict):
            summary[key] = dict(list(deps.items())[:60])
    return summary


def _extract_dockerfile_images(content: str) -> list[dict[str, Any]]:
    images = []
    for line in content.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = re.match(r"(?i)^FROM\s+(?:--[^\s]+\s+)*([^\s]+)", stripped)
        if match:
            img = match.group(1)
            images.append({"image": img, "unpinned_or_latest": _is_mutable_image_tag(img)})
    return images


def _extract_yaml_images(content: str) -> list[dict[str, Any]]:
    images = []
    for match in re.finditer(r"(?m)^\s*-?\s*image:\s*([^\s#]+)", content):
        img = match.group(1).strip().strip('"').strip("'")
        images.append({"image": img, "unpinned_or_latest": _is_mutable_image_tag(img)})
    return images


def _extract_workflow_actions(content: str) -> list[dict[str, Any]]:
    actions = []
    for match in re.finditer(r"(?m)^\s*-?\s*uses:\s*([^\s#]+)", content):
        ref = match.group(1).strip().strip('"').strip("'")
        if ref.startswith("./") or ref.startswith("docker://"):
            continue
        pinned_sha = bool(re.search(r"@[0-9a-fA-F]{40}$", ref))
        actions.append({"action": ref, "pinned_sha": pinned_sha})
    return actions


def _extract_requirements_packages(content: str) -> list[str]:
    pkgs = []
    for line in content.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "-")):
            continue
        pkgs.append(stripped.split("#", 1)[0].strip())
    return pkgs[:80]


def scan_github_repo_dependencies(owner: str, repo: str, ref: str = "") -> str:
    """Scan a GitHub repository tree for manifests, Dockerfiles, K8s YAML, IaC, and workflows.

    Discovers frontend (React/Node.js), backend (Python/Go/Java/Rust), Docker,
    Kubernetes, Helm, Terraform, and GitHub Actions files, extracts key
    dependencies/images/actions, and flags unpinned ``:latest`` images or
    non-SHA-pinned workflow actions.
    """
    owner_q = urllib.parse.quote(owner.strip(), safe="")
    repo_q = urllib.parse.quote(repo.strip(), safe="")
    resolved_ref = ref.strip() or _resolve_default_branch(owner_q, repo_q) or "main"
    ref_q = urllib.parse.quote(resolved_ref, safe="")

    tree_data, _, error = _github_get(f"/repos/{owner_q}/{repo_q}/git/trees/{ref_q}?recursive=1")
    if error:
        return error

    tree = tree_data.get("tree", []) if isinstance(tree_data, dict) else []
    discovered: dict[str, list[str]] = {}
    for entry in tree:
        if not isinstance(entry, dict) or entry.get("type") != "blob":
            continue
        path = str(entry.get("path", ""))
        category = _classify_manifest_path(path)
        if category:
            discovered.setdefault(category, []).append(path)

    findings: dict[str, Any] = {
        "repository": f"{owner}/{repo}",
        "ref": resolved_ref,
        "truncated_tree": bool(tree_data.get("truncated")) if isinstance(tree_data, dict) else False,
        "discovered_files": discovered,
        "package_json": [],
        "python_requirements": [],
        "docker_images": [],
        "kubernetes_or_compose_images": [],
        "github_actions": [],
        "risk_flags": [],
    }

    fetched_count = 0
    for path in discovered.get("node_frontend_backend", []):
        if fetched_count >= MAX_SCAN_FILES or not path.lower().endswith("package.json"):
            continue
        content = _fetch_raw_file_content(owner_q, repo_q, path, resolved_ref)
        fetched_count += 1
        if content:
            findings["package_json"].append(
                {"path": path, "summary": _extract_package_json_summary(content)}
            )

    for path in discovered.get("python", []):
        if fetched_count >= MAX_SCAN_FILES:
            break
        if "requirements" in path.lower() and path.lower().endswith(".txt"):
            content = _fetch_raw_file_content(owner_q, repo_q, path, resolved_ref)
            fetched_count += 1
            if content:
                findings["python_requirements"].append(
                    {"path": path, "packages": _extract_requirements_packages(content)}
                )

    for path in discovered.get("docker", []):
        if fetched_count >= MAX_SCAN_FILES:
            break
        content = _fetch_raw_file_content(owner_q, repo_q, path, resolved_ref)
        fetched_count += 1
        if content:
            images = _extract_dockerfile_images(content)
            findings["docker_images"].append({"path": path, "images": images})
            for img in images:
                if img["unpinned_or_latest"]:
                    findings["risk_flags"].append(
                        f"Unpinned/latest Docker base image in {path}: {img['image']}"
                    )

    for category in ("docker_compose", "kubernetes"):
        for path in discovered.get(category, []):
            if fetched_count >= MAX_SCAN_FILES:
                break
            content = _fetch_raw_file_content(owner_q, repo_q, path, resolved_ref)
            fetched_count += 1
            if content:
                images = _extract_yaml_images(content)
                if images:
                    findings["kubernetes_or_compose_images"].append({"path": path, "images": images})
                    for img in images:
                        if img["unpinned_or_latest"]:
                            findings["risk_flags"].append(
                                f"Unpinned/latest container image in {path}: {img['image']}"
                            )

    for path in discovered.get("github_actions", []):
        if fetched_count >= MAX_SCAN_FILES:
            break
        content = _fetch_raw_file_content(owner_q, repo_q, path, resolved_ref)
        fetched_count += 1
        if content:
            actions = _extract_workflow_actions(content)
            if actions:
                findings["github_actions"].append({"path": path, "actions": actions})
                for action in actions:
                    if not action["pinned_sha"]:
                        findings["risk_flags"].append(
                            f"Workflow action not pinned to commit SHA in {path}: {action['action']}"
                        )

    return json.dumps(findings, indent=2)
