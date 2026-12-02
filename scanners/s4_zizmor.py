"""S4: static audit of GitHub Actions workflows, using zizmor. Workflows are never executed."""
import json

from scanner_kit import Adapter, Finding, Result, ToolFailed

# Short fixes for the audits seen most often; every finding also links to zizmor's documentation for its audit.
FIXES = {
    "artipacked": "Set persist-credentials: false on actions/checkout so the token is not left in .git/config.",
    "template-injection": "Pass the ${{ }} expression through an env: variable and use \"$VAR\" in the script instead of expanding it inline.",
    "unpinned-uses": "Pin the action to a full commit SHA (uses: owner/action@<40-char sha> # vX.Y).",
    "dangerous-triggers": "Avoid pull_request_target and workflow_run, or never check out and run the pull request's code in them.",
    "excessive-permissions": "Add a permissions: block granting only what the job needs, for example contents: read.",
    "unpinned-images": "Pin container images to a digest (image@sha256:...).",
    "cache-poisoning": "Do not restore caches in release workflows, or scope cache keys so untrusted runs cannot write them.",
}

SEVERITY = {"Unknown": "unknown", "Informational": "info", "Low": "low", "Medium": "medium", "High": "high"}
# zizmor exits 0 when clean and with 10 to 14 when findings exist, by highest severity.
OK_CODES = {0, 10, 11, 12, 13, 14}


def _where(item):
    for loc in item.get("locations") or []:
        if (loc.get("symbolic") or {}).get("kind") == "Primary" or len(item["locations"]) == 1:
            key = ((loc.get("symbolic") or {}).get("key") or {}).get("Local") or {}
            row = ((loc.get("concrete") or {}).get("location") or {}).get("start_point", {}).get("row")
            return key.get("verbatim_path") or key.get("given_path") or "", (f"line {row + 1}" if isinstance(row, int) else "file")
    return "", "file"


class ZizmorAdapter(Adapter):
    id = "s4"
    name = "CI/CD Pipeline Auditor"
    description = "Audits GitHub Actions workflow files for unsafe patterns without running them."
    capabilities = ["ci", "cd", "github-actions", "workflow"]
    tool = "zizmor"
    accepts_patterns = [".github/workflows/*.yml", ".github/workflows/*.yaml"]

    def scan(self, ctx):
        done = ctx.run(["zizmor", "--offline", "--format=json", *ctx.files])
        if done.code not in OK_CODES:
            raise ToolFailed("zizmor did not complete")
        try:
            raw = json.loads(done.stdout)
        except ValueError:
            raise ToolFailed("zizmor produced an unreadable report")
        findings = []
        for item in raw:
            path, where = _where(item)
            sev = (item.get("determinations") or {}).get("severity")
            findings.append(Finding(str(item.get("ident", "unknown")), SEVERITY.get(sev, "unknown"), ctx.rel(path), where,
                                    str(item.get("desc") or "Workflow issue"),
                                    " ".join(x for x in (FIXES.get(str(item.get("ident"))), item.get("url")) if x) or None))
        return Result("complete", findings)
