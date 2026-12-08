"""Stage 2 · Semgrep scan (deterministic, no model). Owner: e-moreno.

Input: the discovery output (an UploadInventory, a dict, a JSON file or raw model text).
Output: contracts.ScanCandidates.

Route mapping is discovery's job; this stage only finds upload vulnerabilities, and only in the
files stage 1 reports. All Semgrep calls go through the semgrep-upload-scan skill
(skills/semgrep-upload-scan/scripts/scan_uploads.py):

  1. Run the rule tests; stop if they fail (rules_failed).
  2. Build the scope from the inventory, leniently: handler and route files, the modules of the
     view, storage_helpers and forms, and the files cited in settings. Unusable references become
     warnings, not failures.
  3. Run the upload rules on that scope.
  4. Attribute each finding to an entry point (its view, then its helpers, then its forms);
     configuration findings and others in scanned files get entry_point_id=None.
"""

from pathlib import Path
from time import perf_counter

from pydantic import ValidationError

from ..config import STAGES
from ..contracts import ScanCandidates
from ..harness import finish, new_record
from ..tools import scanner
from . import RunContext

LIMITS = STAGES["scan"].limits


def run(ctx: RunContext, inventory, *, check_rules=True):
    """`inventory` may be an UploadInventory, a dict, a Path to JSON, or text containing JSON."""
    record = new_record("scan")
    started = perf_counter()
    module = scanner()
    timeout = max(5, int(LIMITS.seconds))

    def call(name, arguments, function):
        event = {"name": name, "arguments": arguments, "status": "attempted"}
        record["tool_requests"].append(event)
        call_started = perf_counter()
        try:
            result = function()
            event["status"] = "ok"
            return result
        except module.ScanError as exc:
            event.update(status="error", error_category=exc.category, detail=exc.detail)
            raise
        finally:
            event["seconds"] = round(perf_counter() - call_started, 3)

    try:
        if check_rules:
            passed, summary = call("semgrep_rule_tests", {}, lambda: module.run_rule_tests(timeout=timeout))
            record["rule_tests"] = summary
            if not passed:
                return None, finish(record, started, error="rules_failed", details={"summary": summary})
        source = Path(inventory) if isinstance(inventory, str) and len(inventory) < 1024 \
            and Path(inventory).is_file() else inventory
        result = call("scan_uploads", {"mode": "inventory", "repo": ctx.repo_dir.name},
                      lambda: module.scan_inventory(source, ctx.repo_dir, timeout=timeout))
        artifact = ScanCandidates.model_validate(result)
    except module.ScanError as exc:
        return None, finish(record, started, error=exc.category, details={"detail": exc.detail})
    except ValidationError as exc:
        return None, finish(record, started, error="invalid_output",
                            details=[{"type": e["type"], "loc": list(e["loc"])} for e in exc.errors()[:8]])
    record["warnings"] = artifact.warnings
    return artifact, finish(record, started, artifact=artifact)
