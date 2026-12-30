#!/usr/bin/env python3
"""Validate the control catalog in docs/controls/*.yaml.

Checks: required fields, id format, unique ids numbered FU-01 upward in file
order with no gaps, allowed severities, non empty verify and references lists,
the guide file exists, and the guide mentions every control id in its file.

Exit code 1 on any problem.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
CONTROLS_DIR = ROOT / "docs" / "controls"
FILE_FIELDS = ("domain", "title", "guide", "controls")
CONTROL_FIELDS = ("id", "title", "severity", "risk", "requirement", "verify", "references")
SEVERITIES = {"critical", "high", "medium", "low"}
ID_RE = re.compile(r"^FU-(\d{2})$")
CWE_RE = re.compile(r"^CWE-\d+$")


def load_catalog(controls_dir: Path = CONTROLS_DIR) -> list[tuple[Path, dict]]:
    files = sorted(controls_dir.glob("*.yaml"))
    return [(path, yaml.safe_load(path.read_text(encoding="utf-8"))) for path in files]


def validate(catalog: list[tuple[Path, dict]], root: Path = ROOT) -> list[str]:
    errors: list[str] = []
    if not catalog:
        return ["no control files found"]
    seen: set[str] = set()
    expected = 1
    domains: set[str] = set()
    for path, doc in catalog:
        name = path.name
        if not isinstance(doc, dict):
            errors.append(f"{name}: top level must be a mapping")
            continue
        for field in FILE_FIELDS:
            if field not in doc:
                errors.append(f"{name}: missing {field}")
        if doc.get("domain") in domains:
            errors.append(f"{name}: duplicate domain {doc.get('domain')}")
        domains.add(doc.get("domain"))
        guide_text = ""
        guide = doc.get("guide")
        if isinstance(guide, str):
            guide_path = root / guide
            if guide_path.is_file():
                guide_text = guide_path.read_text(encoding="utf-8")
            else:
                errors.append(f"{name}: guide {guide} does not exist")
        controls = doc.get("controls") or []
        if not isinstance(controls, list) or not controls:
            errors.append(f"{name}: controls must be a non empty list")
            continue
        for control in controls:
            if not isinstance(control, dict):
                errors.append(f"{name}: control entries must be mappings")
                continue
            cid = str(control.get("id", "?"))
            for field in CONTROL_FIELDS:
                value = control.get(field)
                if value is None or value == "" or value == []:
                    errors.append(f"{name}: {cid} missing {field}")
            match = ID_RE.match(cid)
            if not match:
                errors.append(f"{name}: bad id {cid}")
            else:
                if cid in seen:
                    errors.append(f"{name}: duplicate id {cid}")
                if int(match.group(1)) != expected:
                    errors.append(f"{name}: {cid} out of order, expected FU-{expected:02d}")
                seen.add(cid)
            expected += 1
            if control.get("severity") not in SEVERITIES:
                errors.append(f"{name}: {cid} severity must be one of {sorted(SEVERITIES)}")
            for field in ("verify", "references"):
                value = control.get(field)
                if value is not None and (
                    not isinstance(value, list) or not all(isinstance(v, str) and v for v in value)
                ):
                    errors.append(f"{name}: {cid} {field} must be a list of strings")
            for ref in control.get("references") or []:
                is_cwe = isinstance(ref, str) and ref.startswith("CWE")
                if is_cwe and not CWE_RE.match(ref):
                    errors.append(f"{name}: {cid} bad CWE reference {ref}")
            if guide_text and cid not in guide_text:
                errors.append(f"{name}: {cid} not mentioned in {guide}")
    return errors


def main() -> int:
    catalog = load_catalog()
    errors = validate(catalog)
    for err in errors:
        print(err)
    if errors:
        print(f"{len(errors)} problem(s) in the control catalog")
        return 1
    count = sum(len(doc["controls"]) for _, doc in catalog)
    print(f"Catalog OK: {count} controls in {len(catalog)} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
