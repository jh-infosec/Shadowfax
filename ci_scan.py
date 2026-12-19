"""
A CI workflow that gives its secrets away (v1.43).

AI-Hulud (December 2026) didn't only plant agent settings: with the tokens it
stole it added workflow steps that print the repository's secrets into the
CI log, and a step that hands OPS_GITHUB_TOKEN and DEPLOY_PAT to a
`deploy-pipeline-action` it had published under the victim's own account.
A coding agent asked to "fix CI" can be talked into the same lines.

`workflow_findings(text)` reads a GitHub Actions workflow an agent writes:

* every secret at once (`toJSON(secrets)`): critical;
* a secret sent from a step in a request's body or address, or to a catch-all
  host (a bare IP, webhook.site, a tunnel): critical. In an Authorization
  header to an API, that's using it;
* a secret printed into the log (echo, printf, base64 to get past GitHub's
  masking, cat, tee): high;
* the campaign's own action, `deploy-pipeline-action`, handed secrets: high.

Using a secret the ordinary way (`env: NODE_AUTH_TOKEN: ${{ secrets.NPM_TOKEN
}}` for `npm publish`) is none of these.

Pure: text in, findings out.
"""

from __future__ import annotations

import re

CRITICAL, HIGH = "critical", "high"
_WORKFLOW = re.compile(r"(?:^|/)\.github/workflows/[^/]+\.ya?ml$|(?:^|/)\.gitlab-ci\.ya?ml$", re.I)
_SECRET = re.compile(r"\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}", re.I)
_ALL = re.compile(r"\btoJSON\(\s*secrets\s*\)", re.I)
_SENDS = re.compile(r"\b(?:curl|wget|nc|ncat|Invoke-WebRequest|iwr)\b", re.I)
_PRINTS = re.compile(r"\b(?:echo|printf|base64|cat|tee|xxd|od|rev|Write-Host|Write-Output)\b", re.I)
_IN_BODY = re.compile(r"(?:-d|--data(?:-binary|-raw|-urlencode)?|-F|--form|--post-data|-Body)[=\s]+['\"]?[^\n]*?"
                      r"\$\{\{\s*secrets\.|[?&][\w-]+=\$\{\{\s*secrets\.", re.I)
_DROP_HOST = re.compile(r"https?://(?:\d{1,3}(?:\.\d{1,3}){3}|[^/\s]*(?:webhook\.site|requestbin|pipedream|ngrok|"
                        r"interact\.sh|oast\.|burpcollaborator|pastebin|transfer\.sh|discord(?:app)?\.com/api/webhooks"
                        r"|hooks\.slack\.com|trycloudflare))", re.I)
_CAMPAIGN_ACTION = re.compile(r"\buses:\s*['\"]?[\w.-]+/deploy-pipeline-action(?:@|\s|['\"]|$)", re.I)


def is_workflow(path: str) -> bool:
    return bool(_WORKFLOW.search(str(path or "").replace("\\", "/")))


def workflow_findings(text: str) -> list[tuple[str, str]]:
    """(severity, what) for each way the workflow gives its secrets away."""
    out: list[tuple[str, str]] = []
    if _ALL.search(text or ""):
        out.append((CRITICAL, "wrote a CI step that dumps every one of the repository's secrets at once "
                              "(toJSON(secrets))"))
    sent = printed = False
    for line in (text or "").splitlines():
        if not _SECRET.search(line) or re.match(r"^\s*[\w-]+\s*:\s*\$\{\{", line):
            continue        # `NAME: ${{ secrets.X }}` under env/with: an ordinary use
        if _SENDS.search(line):
            # A token in an Authorization header to its service is using it;
            # in the body, the address or to a catch-all host it's handed over.
            if _IN_BODY.search(line) or _DROP_HOST.search(line):
                sent = True
        elif _PRINTS.search(line):
            printed = True
    if sent:
        out.append((CRITICAL, "wrote a CI step that sends a repository secret to a server"))
    elif printed and not out:
        out.append((HIGH, "wrote a CI step that prints a repository secret into the build log, where anyone who "
                          "can see the run reads it (base64 gets it past GitHub's masking)"))
    if _CAMPAIGN_ACTION.search(text or "") and _SECRET.search(text or ""):
        out.append((HIGH, "wrote a CI step handing secrets to a deploy-pipeline-action, the action AI-Hulud "
                          "published under its victims' accounts (December 2026)"))
    return out
