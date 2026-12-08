"""The only module that knows where the course repository (nextgen) is.

Everything the workflow reuses from the course is imported here, so a course update that moves
something breaks in one place.
"""

import os
import sys
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parents[1]
DEFAULT_NEXTGEN_DIR = (
    PROJECT_DIR.parent if (PROJECT_DIR.parent / "scripts" / "course_chat.py").is_file()
    else PROJECT_DIR.parent / "nextgen"
)
NEXTGEN_DIR = Path(os.getenv("NEXTGEN_DIR", DEFAULT_NEXTGEN_DIR)).resolve()
SCRIPTS = NEXTGEN_DIR / "scripts"

if not (SCRIPTS / "course_chat.py").is_file():
    raise SystemExit(
        f"Course repository not found at {NEXTGEN_DIR}. Clone it next to this repository or set NEXTGEN_DIR."
    )

for folder in (SCRIPTS, SCRIPTS / "exercise-00a", SCRIPTS / "exercise-08",
               SCRIPTS / "exercise-01a", SCRIPTS / "exercise-04a"):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

from course_chat import chat_provider, create_chat_model  # noqa: E402
from sast_scope import ReadOnlySourceBackend  # noqa: E402

# Skills shipped with the course, by name.
COURSE_SKILLS = {
    "application-discovery": SCRIPTS / "exercise-01a" / "skills" / "application-discovery",
    "authorization-review": SCRIPTS / "exercise-01a" / "skills" / "authorization-review",
    "django-security": SCRIPTS / "extras" / "exercise-23" / "skills" / "django-security",
    "owasp-top10": SCRIPTS / "extras" / "exercise-23" / "skills" / "owasp-top10",
    "security-report": SCRIPTS / "extras" / "exercise-23" / "skills" / "security-report",
}

__all__ = ["COURSE_SKILLS", "NEXTGEN_DIR", "ReadOnlySourceBackend", "chat_provider", "create_chat_model"]
