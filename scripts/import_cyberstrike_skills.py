#!/usr/bin/env python3
"""Import CyberStrike skills into ARTEX's flat, confined skill layout.

Why this exists
---------------
CyberStrike's skill tree (.cyberstrike/skill) is deeply nested (7,600+ SKILL.md
files) and carries frontmatter fields ARTEX's loader does not understand.
ARTEX's skill loader (server/pathconfine.go -> norma skill.LoadDir) only reads
one level: skills/<name>/SKILL.md. Copying the upstream tree verbatim therefore
loads only the flat top-level skills and silently drops the rest.

This tool imports an explicit allowlist (or the flat skills) into
skills/<name>/SKILL.md with:
  * a flattened, validated directory name (ARTEX matches visibility by the
    directory basename, while Skill invocation uses the frontmatter name),
  * frontmatter reduced to fields ARTEX actually parses (name, description,
    license, compatibility), with license/provenance added,
  * an ARTEX operating-rules header that takes precedence over upstream text,
  * a per-skill ATTRIBUTION.md, and
  * a safety check that refuses to emit skills still calling CyberStrike-only
    tools such as `attack_script` unless --allow-unadapted is passed.

Adapted skills are not generated from this script at runtime: after import,
review and edit skills/<name>/SKILL.md to replace CyberStrike-only tools with
ARTEX tools/binaries and to follow ARTEX evidence rules. Run --check to verify
the imported set stays valid.

Examples
--------
    python scripts/import_cyberstrike_skills.py --list --flat-only
    python scripts/import_cyberstrike_skills.py --skills attack-cors,attack-race-condition --dry-run
    python scripts/import_cyberstrike_skills.py --skills attack-cors --out /tmp/skills-test
    python scripts/import_cyberstrike_skills.py --check

Licensing: CyberStrike is AGPL-3.0-only (Copyright (C) 2026 Cyberstrike).
Only import content whose license you can comply with; third-party material in
the upstream tree (e.g. CIS Benchmarks, OWASP WSTG under CC-BY-SA-4.0) keeps
its own terms.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
UPSTREAM_URL = "https://github.com/CyberStrikeus/CyberStrike"
UPSTREAM_LICENSE = "AGPL-3.0-only"
UPSTREAM_COPYRIGHT = "Copyright (C) 2026 Cyberstrike <https://cyberstrike.io/>"
DEFAULT_OUT = REPO_ROOT / "skills"
ADAPTATION_MARKER = "ARTEX adaptation notice"

# CyberStrike-only tool/command names that do not exist in ARTEX. We refuse to
# emit a skill that still calls attack_script (it would actively mislead the
# agent); other names are reported as warnings for the reviewer to rewrite.
HARD_UNSUPPORTED = ("attack_script",)
SOFT_UNSUPPORTED = (
    "report_vulnerability",
    "record_coverage_note",
    "http_replay",
    "http_replay_raw",
    "vortex_",
    "web_get_",
    "methodology_status",
    "inject_probe",
    "access_probe",
)

ARTEX_RULES = f"""> **{ADAPTATION_MARKER}.** Adapted from CyberStrike's skill `{{source_name}}`
> (`{{source_rel}}`, upstream commit `{{commit}}`). Source: {UPSTREAM_URL}
> ({UPSTREAM_LICENSE}; {UPSTREAM_COPYRIGHT}). Changes: frontmatter reduced to
> fields ARTEX parses; ARTEX operating rules and provenance added; CyberStrike-only
> tool references are rewritten or flagged for review. See `../ATTRIBUTION-cyberstrike.md`.
>
> **ARTEX operating rules (override the source where they conflict)**
> - Stay inside the task's authorized scope and declared targets. Route requests
>   through the task's recording proxy/egress controls; respect the task noise
>   profile, impact budget and approval gates.
> - Use the ARTEX tools actually bound to you (`traffic_search`, `traffic_get`,
>   `diff_identity`, `record_fact`, `record_coverage`, `report_finding`,
>   `bind_finding_traffic`, `insert_assets`, `dnslog`, `Skill`, ...) and binaries
>   present in the executor image. If a tool named below is absent, say so and
>   use the closest bound ARTEX tool instead of inventing one.
> - A lead is not a finding. Report only reproduced impact, bound to real recorded
>   traffic (`traffic_refs` with `baseline` and `proof` roles) and verbatim
>   `evidence_quotes`; `prove_goal` fails closed without verified evidence.
> - Out-of-band testing uses only the operator-configured `dnslog` platform; never
>   public interactsh/request-bin services. Do not run destructive or
>   denial-of-service tests outside the written impact budget.
"""

ATTRIBUTION_TEMPLATE = """# Attribution: {name}

- **Upstream project:** CyberStrike ({url})
- **Upstream path:** `{source_rel}`
- **Upstream commit:** `{commit}`
- **Upstream license:** {license} — {copyright}
- **ARTEX license:** AGPL-3.0-only (see repository `LICENSE`)
- **Changes:** {changes}
"""


def strip_bom(text: str) -> str:
    return text[1:] if text.startswith("\ufeff") else text


def split_frontmatter(text: str) -> tuple[str, str]:
    """Return (frontmatter, body). Tolerates CRLF and a leading BOM."""
    text = strip_bom(text).replace("\r\n", "\n").replace("\r", "\n")
    m = re.match(r"^---\s*\n(.*?)\n---\s*(?:\n|$)", text, re.S)
    if not m:
        return "", text
    return m.group(1), text[m.end():]


def unquote_scalar(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return value[1:-1]
    if len(value) >= 2 and value[0] == "'" and value[-1] == "'":
        return value[1:-1].replace("''", "'")
    return value


def parse_scalar_fields(frontmatter: str) -> dict[str, str]:
    """Minimal YAML scalar reader for the fields this importer needs.

    Supports one-line scalars (plain, single/double quoted) and simple block
    scalars (| and >). Lists and maps are ignored here; only name/description/
    license are consumed.
    """
    fields: dict[str, str] = {}
    lines = frontmatter.split("\n")
    i = 0
    while i < len(lines):
        m = re.match(r"^([A-Za-z0-9_-]+):\s*(.*)$", lines[i])
        if not m:
            i += 1
            continue
        key, raw = m.group(1), m.group(2).strip()
        if raw in ("|", "|-", "|+", ">", ">-", ">+"):
            block: list[str] = []
            i += 1
            while i < len(lines) and (lines[i].startswith((" ", "\t")) or not lines[i].strip()):
                block.append(lines[i].strip())
                i += 1
            joiner = "\n" if raw.startswith("|") else " "
            fields[key] = joiner.join(x for x in block if x != "")
            continue
        if raw == "" and i + 1 < len(lines) and lines[i + 1].startswith((" ", "\t", "- ")):
            # Indented list/map: capture as a newline-joined string; not used as a scalar.
            block = []
            i += 1
            while i < len(lines) and (lines[i].startswith((" ", "\t")) or not lines[i].strip()):
                block.append(lines[i].strip())
                i += 1
            fields[key] = "\n".join(block)
            continue
        fields[key] = unquote_scalar(raw)
        i += 1
    return fields


def skill_root_from_source(source: Path) -> Path:
    source = source.resolve()
    if (source / ".cyberstrike" / "skill").is_dir():
        return source / ".cyberstrike" / "skill"
    if (source / "skill").is_dir() and any((source / "skill").glob("*/SKILL.md")):
        return source / "skill"
    if any(source.rglob("SKILL.md")):
        return source
    raise SystemExit(f"error: no CyberStrike skill tree found under {source}")


def default_source() -> Path:
    env = os.environ.get("CYBERSTRIKE_SOURCE")
    candidates = []
    if env:
        candidates.append(Path(env))
    candidates += [
        REPO_ROOT.parent / "CyberStrike",
        REPO_ROOT / "CyberStrike",
        Path.cwd() / "CyberStrike",
        Path.cwd().parent / "CyberStrike",
    ]
    for c in candidates:
        if c.is_dir():
            return c
    raise SystemExit(
        "error: could not locate the CyberStrike checkout; pass --source /path/to/CyberStrike "
        "or set CYBERSTRIKE_SOURCE"
    )


def git_head(repo: Path) -> str:
    try:
        out = subprocess.check_output(
            ["git", "-C", str(repo), "rev-parse", "HEAD"],
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        return out or "unknown"
    except Exception:
        return "unknown"


def slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9-]+", "-", name.strip().lower())
    slug = re.sub(r"-+", "-", slug).strip("-")
    return slug[:64].rstrip("-")


def index_skills(skill_root: Path) -> tuple[list[dict], list[str]]:
    """Walk the source tree once, collecting SKILL.md records and read errors."""
    records: list[dict] = []
    errors: list[str] = []
    for dirpath, dirnames, filenames in os.walk(skill_root, onerror=lambda e: errors.append(str(e))):
        dirnames.sort()
        if "SKILL.md" not in filenames:
            continue
        path = Path(dirpath) / "SKILL.md"
        try:
            with open(path, "rb") as fh:
                raw = fh.read()
            text = raw.decode("utf-8", errors="replace")
        except OSError as e:
            errors.append(f"{path}: {e}")
            continue
        fm, body = split_frontmatter(text)
        fields = parse_scalar_fields(fm)
        name = (fields.get("name") or "").strip() or path.parent.name
        rel = path.relative_to(skill_root).as_posix()
        depth = len(path.relative_to(skill_root).parts) - 1
        records.append(
            {
                "name": name,
                "dir_name": path.parent.name,
                "rel": rel,
                "path": path,
                "flat": depth == 1,
                "description": (fields.get("description") or "").strip(),
                "license": (fields.get("license") or "").strip(),
                "text": text,
            }
        )
    records.sort(key=lambda r: (r["rel"].count("/"), r["rel"]))
    return records, errors


def find_records(records: list[dict], wanted: str) -> list[dict]:
    wanted = wanted.strip()
    exact = [r for r in records if r["name"] == wanted or r["dir_name"] == wanted]
    if exact:
        # Prefer flat entries, then shortest path.
        return sorted(exact, key=lambda r: (not r["flat"], r["rel"].count("/"), r["rel"]))
    rel = [r for r in records if r["rel"] in (wanted, wanted + "/SKILL.md") or r["rel"].startswith(wanted.rstrip("/") + "/")]
    return rel


def describe_problems(body: str, name: str, description: str) -> tuple[list[str], list[str]]:
    hard = [token for token in HARD_UNSUPPORTED if token in body]
    soft = [token for token in SOFT_UNSUPPORTED if token in body]
    if len(description) > 500:
        soft.append(f"description is {len(description)} chars (>500 is clipped by ARTEX)")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", name):
        hard.append(f"invalid ARTEX skill name {name!r}")
    return hard, soft


def render_skill(record: dict, commit: str, name: str, description: str) -> str:
    _, body = split_frontmatter(record["text"])
    body = body.strip("\n")
    header = ARTEX_RULES.format(
        source_name=record["name"],
        source_rel=f".cyberstrike/skill/{record['rel']}",
        commit=commit,
    )
    fm = "\n".join(
        [
            "---",
            f"name: {name}",
            f"description: {json.dumps(description, ensure_ascii=False)}",
            f"license: {UPSTREAM_LICENSE}",
            "compatibility: \"ARTEX adapted from CyberStrike\"",
            "---",
        ]
    )
    return f"{fm}\n\n{header}\n{body}\n"


def render_attribution(record: dict, commit: str, name: str, changes: str) -> str:
    return ATTRIBUTION_TEMPLATE.format(
        name=name,
        url=UPSTREAM_URL,
        source_rel=f".cyberstrike/skill/{record['rel']}",
        commit=commit,
        license=UPSTREAM_LICENSE,
        copyright=UPSTREAM_COPYRIGHT,
        changes=changes,
    )


def cmd_list(records: list[dict], flat_only: bool, errors: list[str]) -> int:
    shown = [r for r in records if (r["flat"] or not flat_only)]
    for r in shown:
        kind = "flat" if r["flat"] else "nested"
        print(f"{r['name']:<56} {kind:<6} {r['rel']}")
    print(f"\n{len(shown)} skills shown ({sum(1 for r in records if r['flat'])} flat, "
          f"{sum(1 for r in records if not r['flat'])} nested; {len(records)} parsed).")
    if errors:
        print(f"warnings: {len(errors)} unreadable path(s)", file=sys.stderr)
    return 0


def cmd_import(args: argparse.Namespace, records: list[dict], commit: str) -> int:
    if args.all_flat:
        selected = [r for r in records if r["flat"]]
    else:
        selected = []
        for wanted in args.skills:
            found = find_records(records, wanted)
            if not found:
                print(f"error: skill {wanted!r} not found in source tree", file=sys.stderr)
                return 1
            if len(found) > 1:
                print(
                    f"warning: {wanted!r} matches {len(found)} source entries; using {found[0]['rel']}",
                    file=sys.stderr,
                )
            selected.append(found[0])

    if not selected:
        print("error: no skills selected (use --skills or --all-flat)", file=sys.stderr)
        return 1

    out_root: Path = args.out.resolve()
    failures = 0
    for record in selected:
        name = slugify(args.name_override or record["name"] or record["dir_name"])
        description = " ".join((record["description"] or "").split())
        if not description:
            description = f"Adapted CyberStrike skill {record['name']}."
        if len(description) > 500:
            description = description[:497].rstrip() + "..."
        _, body = split_frontmatter(record["text"])
        hard, soft = describe_problems(body, name, description)
        if hard and not args.allow_unadapted:
            failures += 1
            print(
                f"error: {record['name']}: unsupported CyberStrike-only reference(s) in body: "
                f"{', '.join(sorted(set(hard)))}. Adapt the skill manually or pass --allow-unadapted.",
                file=sys.stderr,
            )
            continue
        for warning in sorted(set(soft)):
            if warning.startswith("description is"):
                continue
            print(
                f"warning: {record['name']}: still references `{warning}` — rewrite it to an ARTEX tool before use",
                file=sys.stderr,
            )

        dest_dir = out_root / name
        dest = dest_dir / "SKILL.md"
        attribution = dest_dir / "ATTRIBUTION.md"
        rendered = render_skill(record, commit, name, description)
        changes = (
            "Imported by scripts/import_cyberstrike_skills.py: flattened to skills/<name>/SKILL.md, "
            "frontmatter normalized to ARTEX-supported fields, license/provenance and ARTEX operating "
            "rules added. Review and adapt the body before enabling."
        )
        attribution_text = render_attribution(record, commit, name, changes)

        rel_dest = dest.relative_to(REPO_ROOT) if dest.is_relative_to(REPO_ROOT) else dest
        print(f"{'would write' if args.dry_run else 'writing'} {rel_dest}  <- {record['rel']}")
        if args.dry_run:
            continue
        if dest.exists() and not args.force:
            if ADAPTATION_MARKER not in dest.read_text(encoding="utf-8", errors="replace"):
                print(f"error: {dest} exists and is not an imported skill; pass --force to overwrite", file=sys.stderr)
                failures += 1
                continue
            print(f"error: {dest} already exists; pass --force to overwrite (adapted skills are hand-maintained)", file=sys.stderr)
            failures += 1
            continue
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest.write_text(rendered, encoding="utf-8", newline="\n")
        attribution.write_text(attribution_text, encoding="utf-8", newline="\n")
    return 1 if failures else 0


def cmd_check(args: argparse.Namespace, records: list[dict], commit: str) -> int:
    """Validate the imported skills under --out."""
    out_root: Path = args.out.resolve()
    errors: list[str] = []
    imported = 0
    if not out_root.is_dir():
        print(f"error: {out_root} is not a directory", file=sys.stderr)
        return 1
    source_by_name: dict[str, dict] = {}
    for r in records:
        source_by_name.setdefault(r["name"], r)
        source_by_name.setdefault(r["dir_name"], r)
    for skill_dir in sorted(p for p in out_root.iterdir() if p.is_dir()):
        md = skill_dir / "SKILL.md"
        if not md.is_file():
            continue
        text = md.read_text(encoding="utf-8", errors="replace")
        if ADAPTATION_MARKER not in text:
            continue
        imported += 1
        name = skill_dir.name
        fm, body = split_frontmatter(text)
        fields = parse_scalar_fields(fm)
        supported = {"name", "description", "license", "compatibility", "whenToUse", "when_to_use", "mcps", "mcp"}
        for key in fields:
            if key not in supported:
                errors.append(f"{name}: unsupported frontmatter field `{key}` is ignored by ARTEX")
        if fields.get("name") != name:
            errors.append(f"{name}: frontmatter name {fields.get('name')!r} must equal directory name {name!r}")
        description = fields.get("description", "")
        if not description:
            errors.append(f"{name}: missing description")
        elif len(description) > 500:
            errors.append(f"{name}: description is {len(description)} chars; ARTEX clips at 500")
        if not fields.get("license"):
            errors.append(f"{name}: missing license field")
        for token in HARD_UNSUPPORTED:
            if token in body:
                errors.append(f"{name}: body still references unsupported `{token}`")
        for token in SOFT_UNSUPPORTED:
            if token in body:
                errors.append(f"{name}: body still references CyberStrike-only `{token}`")
        attribution = skill_dir / "ATTRIBUTION.md"
        if not attribution.is_file():
            errors.append(f"{name}: missing ATTRIBUTION.md")
        m = re.search(r"upstream commit `([0-9a-f]{7,40})`", body)
        if not m:
            errors.append(f"{name}: provenance header is missing the upstream commit")
        elif attribution.is_file():
            attributed = attribution.read_text(encoding="utf-8", errors="replace")
            if m.group(1) not in attributed:
                errors.append(f"{name}: SKILL.md and ATTRIBUTION.md disagree on the upstream commit")
        src = source_by_name.get(name)
        if src is None:
            errors.append(f"{name}: no matching source skill in CyberStrike tree")
        elif src["rel"] not in body:
            errors.append(f"{name}: provenance header does not name source path {src['rel']}")
    if errors:
        for e in errors:
            print(f"error: {e}", file=sys.stderr)
        print(f"check failed: {len(errors)} problem(s) across {imported} imported skill(s)", file=sys.stderr)
        return 1
    print(f"ok: {imported} imported CyberStrike skill(s) valid under {out_root}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0], formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--source", type=Path, help="CyberStrike repository checkout (default: ../CyberStrike)")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="ARTEX skills directory (default: ./skills)")
    parser.add_argument("--list", action="store_true", help="list skills found in the CyberStrike tree")
    parser.add_argument("--flat-only", action="store_true", help="with --list, show only top-level skills ARTEX can load today")
    parser.add_argument("--skills", action="append", default=[], help="comma-separated skill names/relative paths to import (repeatable)")
    parser.add_argument("--all-flat", action="store_true", help="select all flat (depth 1) CyberStrike skills")
    parser.add_argument("--dry-run", action="store_true", help="print what would be written without writing")
    parser.add_argument("--force", action="store_true", help="overwrite an existing imported skill")
    parser.add_argument("--allow-unadapted", action="store_true", help="write even if CyberStrike-only tools like attack_script remain")
    parser.add_argument("--name-override", default="", help="override the imported skill directory name (single-skill imports only)")
    parser.add_argument("--check", action="store_true", help="validate imported skills already under --out")
    args = parser.parse_args(argv)

    if args.skills:
        # Support both repeated --skills a --skills b and comma-separated --skills a,b.
        args.skills = [s for item in args.skills for s in (x.strip() for x in item.split(",")) if s]
    if args.name_override and len(args.skills) > 1:
        parser.error("--name-override accepts only one skill")
    if not (args.list or args.check or args.skills or args.all_flat):
        parser.error("choose one of --list, --check, --skills, or --all-flat")

    source = (args.source or default_source()).resolve()
    skill_root = skill_root_from_source(source)
    commit = git_head(source)
    records, read_errors = index_skills(skill_root)
    if not records:
        print(f"error: no SKILL.md files found under {skill_root}", file=sys.stderr)
        return 1
    if read_errors and not (args.list or args.check):
        print(f"warning: {len(read_errors)} source path(s) could not be read and were skipped", file=sys.stderr)

    if args.list:
        return cmd_list(records, args.flat_only, read_errors)
    if args.check:
        return cmd_check(args, records, commit)
    return cmd_import(args, records, commit)


if __name__ == "__main__":
    raise SystemExit(main())
