#!/usr/bin/env python3
"""Check required release documents and local Markdown link targets."""

from pathlib import Path
import re
import sys
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
REQUIRED = (
    "LICENSE",
    "VERSION",
    "CHANGELOG.md",
    "README.md",
    "docs/ARCHITECTURE.md",
    "docs/BUILTIN_SERVICES.md",
    "docs/IMPLEMENTATION_PLAN.md",
    "docs/IMPLEMENTATION_STATUS.md",
    "docs/INTERFACE_FREEZE.md",
    "include/cl_envelope.h",
    "docs/RELEASE.md",
    "docs/SECURITY.md",
    "docs/TESTING.md",
    "docs/TIME_SERVICE.md",
    "man/cyberlogicd.1",
    "man/cyberlogic-signer.1",
    "man/cyberlogic-time.1",
    "man/cl_time_service.3",
)
LINK = re.compile(r"\[[^\]]*\]\(([^)]+)\)")


def main() -> int:
    errors = []
    for name in REQUIRED:
        if not (ROOT / name).is_file():
            errors.append(f"missing required release file: {name}")

    for source in (ROOT / "README.md", *(ROOT / "docs").glob("*.md")):
        if not source.is_file():
            continue
        content = source.read_text(encoding="utf-8")
        for match in LINK.finditer(content):
            target = match.group(1).strip().strip("<>")
            if not target or "://" in target or target.startswith(("mailto:", "#")):
                continue
            path_part = unquote(target.split("#", 1)[0])
            if path_part and not (source.parent / path_part).exists():
                errors.append(
                    f"{source.relative_to(ROOT)}: missing link target {path_part}"
                )

    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print("[docs-check] required release files and relative links OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
