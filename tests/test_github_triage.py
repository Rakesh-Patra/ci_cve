"""Unit tests for tools/github_triage.py (offline, mocked HTTP)."""

from __future__ import annotations

import base64
import email.message
import io
import json
import os
import unittest
import urllib.error
from unittest.mock import patch

from tools import github_triage


class _FakeResponse:
    def __init__(self, body: str | bytes, status: int = 200):
        self._bytes = body.encode("utf-8") if isinstance(body, str) else body
        self.status = status

    def read(self) -> bytes:
        return self._bytes

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        return False


def _http_error(
    code: int,
    message: str,
    url: str = "https://api.github.com/test",
    headers: dict[str, str] | None = None,
) -> urllib.error.HTTPError:
    hdrs = email.message.Message()
    for k, v in (headers or {}).items():
        hdrs[k] = v
    fp = io.BytesIO(json.dumps({"message": message}).encode("utf-8"))
    return urllib.error.HTTPError(url, code, message, hdrs, fp)


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


class TestGitHubTriageTools(unittest.TestCase):
    def test_get_github_file_decodes_base64_and_uses_get(self):
        captured_requests = []

        def fake_urlopen(req, timeout=20):
            captured_requests.append(req)
            return _FakeResponse(
                json.dumps(
                    {
                        "path": "Dockerfile",
                        "encoding": "base64",
                        "size": 24,
                        "html_url": "https://github.com/acme/web/blob/main/Dockerfile",
                        "content": _b64("FROM node:20-alpine\n"),
                    }
                )
            )

        with patch("urllib.request.urlopen", side_effect=fake_urlopen):
            out = github_triage.get_github_file("acme", "web", "Dockerfile", ref="main")

        self.assertIn("FROM node:20-alpine", out)
        self.assertEqual(len(captured_requests), 1)
        self.assertEqual(captured_requests[0].get_method(), "GET")

    def test_get_github_file_falls_back_to_default_branch(self):
        def fake_urlopen(req, timeout=20):
            url = req.full_url
            if "ref=main" in url:
                raise _http_error(404, "Not Found", url)
            if url.endswith("/repos/acme/legacy"):
                return _FakeResponse(json.dumps({"default_branch": "master"}))
            if "ref=master" in url:
                return _FakeResponse(
                    json.dumps(
                        {
                            "path": "package.json",
                            "encoding": "base64",
                            "size": 18,
                            "html_url": "https://github.com/acme/legacy/blob/master/package.json",
                            "content": _b64('{"name":"legacy"}'),
                        }
                    )
                )
            raise AssertionError(f"Unexpected URL: {url}")

        with patch("urllib.request.urlopen", side_effect=fake_urlopen):
            out = github_triage.get_github_file("acme", "legacy", "package.json")

        self.assertIn("ref=master", out)
        self.assertIn('"name":"legacy"', out)

    def test_get_github_file_directory_and_truncation(self):
        def fake_dir(req, timeout=20):
            return _FakeResponse(
                json.dumps([{"name": "app.py", "type": "file", "path": "src/app.py", "size": 100}])
            )

        with patch("urllib.request.urlopen", side_effect=fake_dir):
            out = github_triage.get_github_file("acme", "api", "src")
        data = json.loads(out)
        self.assertEqual(data["type"], "directory")
        self.assertEqual(data["entries"][0]["path"], "src/app.py")

        big_text = "x" * (github_triage.MAX_FILE_CHARS + 500)

        def fake_big(req, timeout=20):
            return _FakeResponse(
                json.dumps(
                    {
                        "path": "package-lock.json",
                        "encoding": "base64",
                        "size": len(big_text),
                        "html_url": "https://github.com/acme/api/blob/main/package-lock.json",
                        "content": _b64(big_text),
                    }
                )
            )

        with patch("urllib.request.urlopen", side_effect=fake_big):
            out = github_triage.get_github_file("acme", "api", "package-lock.json")
        self.assertIn("[TRUNCATED", out)

    def test_get_github_file_rate_limit_hint(self):
        def fake_403(req, timeout=20):
            raise _http_error(403, "API rate limit exceeded")

        with patch("urllib.request.urlopen", side_effect=fake_403):
            out = github_triage.get_github_file("acme", "api", "README.md")
        self.assertIn("GITHUB_TOKEN", out)

    def test_get_github_actions_failure_with_log_tail_and_redirect_strips_auth(self):
        redirect_requests = []

        class _FakeOpener:
            def open(self, req, timeout=20):
                raise _http_error(
                    302,
                    "Found",
                    req.full_url,
                    headers={"Location": "https://pipelines.actions.githubusercontent.com/log.txt"},
                )

        def fake_urlopen(req, timeout=20):
            url = req.full_url
            if "/actions/runs?" in url:
                return _FakeResponse(
                    json.dumps(
                        {
                            "workflow_runs": [
                                {
                                    "id": 999,
                                    "name": "CI",
                                    "display_title": "Build",
                                    "head_branch": "main",
                                    "head_sha": "abc123",
                                    "event": "push",
                                    "status": "completed",
                                    "conclusion": "failure",
                                    "html_url": "https://github.com/acme/web/actions/runs/999",
                                }
                            ]
                        }
                    )
                )
            if url.endswith("/actions/runs/999/jobs?per_page=50"):
                return _FakeResponse(
                    json.dumps(
                        {
                            "jobs": [
                                {
                                    "id": 1234,
                                    "name": "test",
                                    "status": "completed",
                                    "conclusion": "failure",
                                    "runner_name": "ubuntu-latest",
                                    "steps": [
                                        {
                                            "number": 1,
                                            "name": "Run pytest",
                                            "status": "completed",
                                            "conclusion": "failure",
                                        }
                                    ],
                                }
                            ]
                        }
                    )
                )
            if "pipelines.actions.githubusercontent.com" in url:
                redirect_requests.append(req)
                log_lines = [f"line {i}" for i in range(150)]
                log_lines[-1] = "ERROR: ModuleNotFoundError: No module named 'foo'"
                return _FakeResponse("\n".join(log_lines))
            raise AssertionError(f"Unexpected URL: {url}")

        with patch.dict(os.environ, {"GITHUB_TOKEN": "ghp_secret_test"}):
            with patch("urllib.request.urlopen", side_effect=fake_urlopen):
                with patch("urllib.request.build_opener", return_value=_FakeOpener()):
                    out = github_triage.get_github_actions_failure("acme", "web")

        data = json.loads(out)
        self.assertEqual(data["run"]["id"], 999)
        self.assertEqual(len(data["failed_jobs"]), 1)
        self.assertIn("ModuleNotFoundError", data["failed_jobs"][0]["log_tail"])
        self.assertEqual(len(redirect_requests), 1)
        self.assertIsNone(redirect_requests[0].get_header("Authorization"))

    def test_get_github_repo_alerts_handles_403_and_404(self):
        def fake_urlopen(req, timeout=20):
            if "dependabot/alerts" in req.full_url:
                raise _http_error(403, "Must have admin rights")
            if "code-scanning/alerts" in req.full_url:
                raise _http_error(404, "no analysis found")
            raise AssertionError(f"Unexpected URL: {req.full_url}")

        with patch("urllib.request.urlopen", side_effect=fake_urlopen):
            out = github_triage.get_github_repo_alerts("acme", "web")

        data = json.loads(out)
        self.assertEqual(data["dependabot_alerts"]["status"], "unavailable")
        self.assertEqual(data["dependabot_alerts"]["http_status"], 403)
        self.assertEqual(data["code_scanning_alerts"]["status"], "unavailable")
        self.assertEqual(data["code_scanning_alerts"]["http_status"], 404)

    def test_search_github_advisories_normalizes_ecosystem(self):
        seen_urls = []

        def fake_urlopen(req, timeout=20):
            seen_urls.append(req.full_url)
            return _FakeResponse(
                json.dumps(
                    [
                        {
                            "ghsa_id": "GHSA-test-0001",
                            "cve_id": "CVE-2025-0001",
                            "severity": "high",
                            "summary": "Test advisory",
                            "published_at": "2025-01-01T00:00:00Z",
                            "html_url": "https://github.com/advisories/GHSA-test-0001",
                            "vulnerabilities": [
                                {
                                    "package": {"ecosystem": "npm", "name": "react"},
                                    "vulnerable_version_range": "< 18.3.1",
                                    "first_patched_version": {"identifier": "18.3.1"},
                                }
                            ],
                        }
                    ]
                )
            )

        with patch("urllib.request.urlopen", side_effect=fake_urlopen):
            out = github_triage.search_github_advisories("react", ecosystem="react")

        self.assertIn("ecosystem=npm", seen_urls[0])
        data = json.loads(out)
        self.assertEqual(data["ecosystem"], "npm")
        self.assertEqual(data["advisories"][0]["cve_id"], "CVE-2025-0001")
        self.assertEqual(data["advisories"][0]["vulnerabilities"][0]["first_patched_version"], "18.3.1")

    def test_scan_github_repo_dependencies_discovers_fullstack_and_flags_risks(self):
        files = {
            "frontend/package.json": json.dumps(
                {"dependencies": {"react": "18.2.0", "axios": "1.6.0"}}
            ),
            "backend/requirements.txt": "requests==2.31.0\nflask==3.0.0\n",
            "Dockerfile": "FROM node:latest\nRUN npm ci\n",
            "k8s/deployment.yaml": "spec:\n  containers:\n    - image: nginx:latest\n",
            ".github/workflows/ci.yml": "steps:\n  - uses: actions/checkout@v4\n",
        }

        def fake_urlopen(req, timeout=20):
            url = req.full_url
            if url.endswith("/repos/acme/fullstack"):
                return _FakeResponse(json.dumps({"default_branch": "main"}))
            if "/git/trees/main?recursive=1" in url:
                return _FakeResponse(
                    json.dumps(
                        {
                            "truncated": False,
                            "tree": [
                                {"path": path, "type": "blob"} for path in files
                            ]
                            + [{"path": "infra/main.tf", "type": "blob"}],
                        }
                    )
                )
            for path, content in files.items():
                if f"/contents/{path}?" in url:
                    return _FakeResponse(
                        json.dumps({"encoding": "base64", "content": _b64(content)})
                    )
            raise AssertionError(f"Unexpected URL: {url}")

        with patch("urllib.request.urlopen", side_effect=fake_urlopen):
            out = github_triage.scan_github_repo_dependencies("acme", "fullstack")

        data = json.loads(out)
        self.assertIn("frontend/package.json", data["discovered_files"]["node_frontend_backend"])
        self.assertIn("backend/requirements.txt", data["discovered_files"]["python"])
        self.assertIn("Dockerfile", data["discovered_files"]["docker"])
        self.assertIn("k8s/deployment.yaml", data["discovered_files"]["kubernetes"])
        self.assertIn(".github/workflows/ci.yml", data["discovered_files"]["github_actions"])
        self.assertIn("infra/main.tf", data["discovered_files"]["terraform"])
        self.assertEqual(len(data["risk_flags"]), 3)


if __name__ == "__main__":
    unittest.main()
