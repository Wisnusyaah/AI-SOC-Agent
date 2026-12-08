"""Assemble a page from its template and partials. There is no build step and no template engine."""

import re
from pathlib import Path

TEMPLATES_DIR = Path(__file__).parent / "templates"
_INCLUDE = re.compile(r"^[ \t]*<!-- include: (partials/[\w/]+\.html) -->[ \t]*\r?\n?$")


def render_template(name: str) -> str:
    """The template with each include line replaced by that partial (one level deep).

    Raises FileNotFoundError when the template or a partial is missing.
    """
    parts = []
    for line in (TEMPLATES_DIR / name).read_text(encoding="utf-8").splitlines(keepends=True):
        match = _INCLUDE.match(line)
        parts.append((TEMPLATES_DIR / match.group(1)).read_text(encoding="utf-8") if match else line)
    return "".join(parts)
