#!/usr/bin/env python3
"""Lists every translatable text in the code and templates and updates app/locales/*.json.

    python3 scripts/i18n-extract.py            # report missing/unused keys per language
    python3 scripts/i18n-extract.py --write    # add missing keys (with an empty value) and drop unused ones

Translatable texts are: _("...") and tr(request, "...") calls, N_("...") markers, Text("...")/UserError("...")
and AbError("..."), the MESSAGES values in app/web.py, the labels/help/choices of settings_store.FIELDS and a few
lookup tables (audit columns, connection types, alarm types, address book rules)."""
from __future__ import annotations

import ast
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "app"
LOCALES = APP / "locales"
CALLS = {"_", "N_", "Text", "UserError", "AbError", "StoreError"}


def from_python(path: Path) -> set[str]:
    out: set[str] = set()
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = node.func.id if isinstance(node.func, ast.Name) else getattr(node.func, "attr", "")
            args = node.args
            if name == "tr" and len(args) >= 2:
                args = args[1:]
            elif name not in CALLS:
                continue
            if args and isinstance(args[0], ast.Constant) and isinstance(args[0].value, str):
                out.add(args[0].value)
    return out


def from_templates() -> set[str]:
    import jinja2
    from jinja2 import nodes
    env = jinja2.Environment()
    out: set[str] = set()
    for t in (APP / "templates").glob("*.html"):
        tree = env.parse(t.read_text(encoding="utf-8"))
        for call in tree.find_all(nodes.Call):
            if (isinstance(call.node, nodes.Name) and call.node.name == "_" and call.args
                    and isinstance(call.args[0], nodes.Const) and isinstance(call.args[0].value, str)):
                out.add(call.args[0].value)
    return out


def from_tables() -> set[str]:
    sys.path.insert(0, str(ROOT))
    import os
    os.environ.setdefault("PUBLIC_URL", "https://example.com")
    os.environ.setdefault("ID_SERVER", "example.com")
    from app import addressbook, settings_store, web  # noqa: E402
    from app.admin_pages import AUDITS  # noqa: E402
    out = set(web.MESSAGES.values())
    out |= set(web.templates.env.globals["conn_types"].values())
    out |= set(web.templates.env.globals["file_dirs"].values())
    out |= set(web.templates.env.globals["alarm_types"].values())
    out |= set(addressbook.RULES.values())
    for f in settings_store.FIELDS:
        out |= {f.label, f.group} | ({f.help} if f.help else set())
        if f.name != "default_language":
            out |= {v for _, v in f.choices}
    for _, title, cols in AUDITS.values():
        out.add(title)
        out |= {label for _, label in cols}
    return out


def all_keys() -> set[str]:
    keys = from_templates() | from_tables()
    for py in APP.glob("*.py"):
        keys |= from_python(py)
    return {k for k in keys if k.strip()}


def main() -> int:
    write = "--write" in sys.argv
    keys = all_keys()
    status = 0
    for path in sorted(LOCALES.glob("*.json")):
        cat = json.loads(path.read_text(encoding="utf-8"))
        missing = sorted(k for k in keys if not cat.get(k))
        unused = sorted(k for k in cat if k not in keys)
        print(f"{path.name}: {len(keys)} keys, {len(missing)} missing, {len(unused)} unused")
        if write:
            new = {k: cat.get(k, "") for k in sorted(keys)}
            path.write_text(json.dumps(new, ensure_ascii=False, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        elif missing:
            status = 1
            for k in missing[:20]:
                print("   missing:", k)
    if "--list" in sys.argv:
        print(json.dumps(sorted(keys), ensure_ascii=False, indent=1))
    return status


if __name__ == "__main__":
    raise SystemExit(main())
