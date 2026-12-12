from managed_deepagents import define_deep_agent

from tools.github_triage import (
    get_github_actions_failure,
    get_github_file,
    get_github_repo_alerts,
    scan_github_repo_dependencies,
    search_github_advisories,
)

agent = define_deep_agent(
    name="research-assistant",
    model="google_genai:gemini-3.5-flash-lite",
    tools=[
        get_github_file,
        get_github_actions_failure,
        get_github_repo_alerts,
        search_github_advisories,
        scan_github_repo_dependencies,
    ],
)
