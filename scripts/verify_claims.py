#!/usr/bin/env python3
"""
verify_claims.py — Source-grounded claim & coverage verifier (stdlib only).

Checks a claims ledger (.agents/claims/*.claims.json) so that every documented fact is
traceable to a VERBATIM source file, and no source bullet is silently omitted.

Check types
  claims   : `doc_text` must appear in the doc AND `quote` must appear verbatim in the source.
             Optional `version` (e.g. "v1.4.8"): the quote must sit inside that release's section
             of the source (sections start at lines like "[v1.4.8](https://...)"), and the
             version string must appear in `doc_text`. Catches mislabelled versions.
  forbid   : `text` must NOT appear in the doc (regression guard for known fabrications).
  derive   : expected items are EXTRACTED FROM THE SOURCE by regex (never typed by hand) and
             every item must appear in the doc. Optional `expect_count` guards the extractor.
  coverage : extracts all source items matching `line_matching` (with `expect_count` guard) and
             verifies every item is either covered by a PASSING `claims` entry on that source or
             explicitly listed in `exempt` with a verbatim `quote`, optional `version`, and
             non-empty `reason`. Catches silent omissions when syncing release notes or specs.

Matching normalises whitespace, curly quotes, and markdown emphasis/backticks on both sides.

Usage:  python .agents/scripts/verify_claims.py [LEDGER ...]   (default: .agents/claims/*.claims.json)
Exit:   0 = all pass | 1 = any failure | 2 = usage/config error
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if not (REPO / ".agents" / "claims").is_dir():
    REPO = Path.cwd()
SECTION_HDR = re.compile(r"^(?:#+\s*)?\[(v\d+\.\d+\.\d+)\]\(")
TRANS = str.maketrans({"\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"',
                       "\u2013": "-", "\u2014": "-", "\u00a0": " "})


def norm(s: str) -> str:
    s = s.translate(TRANS).replace("`", "").replace("**", "").replace("\\|", "|")
    return re.sub(r"\s+", " ", s).strip()


def resolve(p: str, base: Path) -> Path:
    path = Path(p)
    return path if path.is_absolute() else (base / path)


def parse_sections(raw_text: str) -> list[tuple[str | None, str]]:
    """Splits raw markdown into [(version_or_None, norm(section_body)), ...] on SECTION_HDR lines."""
    sections: list[tuple[str | None, str]] = []
    cur_ver: str | None = None
    buf: list[str] = []
    for raw_line in raw_text.splitlines():
        m_ver = SECTION_HDR.match(raw_line.strip())
        if m_ver:
            if buf:
                sections.append((cur_ver, norm("\n".join(buf))))
            cur_ver = m_ver.group(1)
            buf = [raw_line]
        else:
            buf.append(raw_line)
    if buf:
        sections.append((cur_ver, norm("\n".join(buf))))
    return sections


def extract_source_items(raw_text: str, line_rx: re.Pattern[str]) -> list[tuple[str | None, str, str]]:
    """Returns [(section_version, raw_line, norm_line), ...] for lines matching line_rx."""
    cur_ver: str | None = None
    items: list[tuple[str | None, str, str]] = []
    for raw_line in raw_text.splitlines():
        stripped = raw_line.strip()
        m_ver = SECTION_HDR.match(stripped)
        if m_ver:
            cur_ver = m_ver.group(1)
            continue
        if stripped and line_rx.match(stripped):
            items.append((cur_ver, stripped, norm(stripped)))
    return items


def _has_version_token(text: str, ver: str) -> bool:
    return bool(re.search(rf"(?<![A-Za-z0-9_.]){re.escape(ver)}(?!\d)", text))


def main(argv: list[str]) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if any(a in ("-h", "--help") for a in argv):
        print(__doc__.strip())
        return 0
    ledgers = [Path(a) for a in argv] or sorted((REPO / ".agents" / "claims").glob("*.claims.json"))
    if not ledgers:
        print("No ledgers found.", file=sys.stderr)
        return 2
    total = failed = 0
    for ledger in ledgers:
        try:
            cfg = json.loads(ledger.read_text(encoding="utf-8"))
            if not isinstance(cfg, dict):
                raise ValueError("ledger root must be a JSON object")
            base = ledger.parent
            src_raw = {k: resolve(v, base).read_text(encoding="utf-8") for k, v in cfg["sources"].items()}
            src = {k: norm(v) for k, v in src_raw.items()}
            src_sections = {k: parse_sections(v) for k, v in src_raw.items()}
            doc = {k: norm(resolve(v, base).read_text(encoding="utf-8")) for k, v in cfg["docs"].items()}
        except (KeyError, OSError, ValueError, TypeError, json.JSONDecodeError) as e:
            print(f"[CONFIG] {ledger.name}: {e}", file=sys.stderr)
            return 2
        print(f"=== {ledger.name} ===")

        passing_by_source: dict[str, list[tuple[str | None, str]]] = {k: [] for k in src}

        for c in cfg.get("claims", []):
            total += 1
            errs = []
            try:
                doc_key = c["doc"]
                src_key = c["source"]
                doc_raw = c["doc_text"]
                q_raw = c["quote"]
                doc_norm = doc[doc_key]
                src_norm = src[src_key]
                sections = src_sections[src_key]
            except (KeyError, TypeError) as e:
                print(f"[CONFIG] {ledger.name} claim {c!r}: {e}", file=sys.stderr)
                return 2
            d, q = norm(doc_raw), norm(q_raw)
            if not d:
                errs.append("doc_text is empty")
            elif d not in doc_norm:
                errs.append("doc_text not found in doc")
            if not q:
                errs.append("quote is empty")
                qi = -1
            else:
                qi = src_norm.find(q)
                if qi < 0:
                    errs.append("quote NOT verbatim in source")
            ver = c.get("version")
            if ver:
                if not _has_version_token(doc_raw, ver):
                    errs.append(f"version {ver} missing from doc_text")
                if qi >= 0:
                    in_ver = any(s_ver == ver and q in s_body for s_ver, s_body in sections)
                    if not in_ver:
                        found_vers = sorted({s_ver or "unversioned" for s_ver, s_body in sections if q in s_body})
                        errs.append(f"quote is in {found_vers} section(s), not {ver}")
            if not errs:
                passing_by_source.setdefault(src_key, []).append((ver, q))
            status = "FAIL" if errs else "PASS"
            failed += bool(errs)
            print(f"  [{status}] {c['id']}" + (f"  -> {'; '.join(errs)}" if errs else ""))

        for f in cfg.get("forbid", []):
            total += 1
            try:
                doc_norm = doc[f["doc"]]
                needle = norm(f["text"])
            except (KeyError, TypeError) as e:
                print(f"[CONFIG] {ledger.name} forbid {f!r}: {e}", file=sys.stderr)
                return 2
            if not needle:
                print(f"[CONFIG] {ledger.name} forbid {f.get('id')}: empty text", file=sys.stderr)
                return 2
            if f.get("case_insensitive"):
                hit = needle.lower() in doc_norm.lower()
            else:
                hit = needle in doc_norm
            failed += hit
            print(f"  [{'FAIL' if hit else 'PASS'}] forbid:{f['id']} '{f['text']}'" + (f"  -> present ({f.get('why','')})" if hit else ""))

        for dv in cfg.get("derive", []):
            total += 1
            try:
                rx = re.compile(dv["after_line_matching"])
                lines = [l.strip() for l in src_raw[dv["source"]].splitlines()]
                target_doc = doc[dv["doc"]]
            except (KeyError, TypeError, re.error) as e:
                print(f"[CONFIG] {ledger.name} derive {dv!r}: {e}", file=sys.stderr)
                return 2
            items = [lines[i + 1] for i, l in enumerate(lines[:-1]) if rx.match(l) and lines[i + 1]]
            errs = []
            if "expect_count" in dv and len(items) != dv["expect_count"]:
                errs.append(f"extractor found {len(items)} items, expected {dv['expect_count']}")
            missing = [it for it in items if norm(it) not in target_doc]
            if missing:
                errs.append(f"missing in doc: {missing}")
            failed += bool(errs)
            print(f"  [{'FAIL' if errs else 'PASS'}] derive:{dv['id']} ({len(items)} items from source)" + (f"  -> {'; '.join(errs)}" if errs else ""))

        for cov in cfg.get("coverage", []):
            total += 1
            try:
                line_rx = re.compile(cov["line_matching"])
                bullets = extract_source_items(src_raw[cov["source"]], line_rx)
            except (KeyError, TypeError, re.error) as e:
                print(f"[CONFIG] {ledger.name} coverage {cov!r}: {e}", file=sys.stderr)
                return 2
            errs = []
            if "expect_count" in cov and len(bullets) != cov["expect_count"]:
                errs.append(f"extractor found {len(bullets)} items, expected {cov['expect_count']}")

            valid_exempts: list[tuple[str | None, str]] = []
            for idx, ex in enumerate(cov.get("exempt", [])):
                ex_q = norm(ex.get("quote", ""))
                ex_ver = ex.get("version")
                ex_reason = str(ex.get("reason", "")).strip()
                if not ex_q or len(ex_reason) < 10:
                    errs.append(f"exempt[{idx}] missing quote or reason (<10 chars)")
                    continue
                matched_vers = [
                    b_ver for b_ver, _, b_norm in bullets
                    if ex_q in b_norm and (ex_ver is None or b_ver == ex_ver)
                ]
                if not matched_vers:
                    errs.append(f"exempt[{idx}] quote NOT verbatim in extracted items: '{ex.get('quote','')[:50]}'")
                    continue
                if len(matched_vers) > 1:
                    errs.append(f"exempt[{idx}] quote matches {len(matched_vers)} items (must match 1): '{ex.get('quote','')[:50]}'")
                    continue
                if ex_ver and ex_ver not in matched_vers:
                    errs.append(f"exempt[{idx}] quote is in {matched_vers}, not {ex_ver}")
                    continue
                valid_exempts.append((ex_ver, ex_q))

            src_passing = passing_by_source.get(cov["source"], [])
            for c_ver, q in src_passing:
                c_hits = [1 for b_ver, _, b_norm in bullets if q in b_norm and (c_ver in (None, b_ver))]
                if len(c_hits) > 1:
                    errs.append(f"claim quote matches {len(c_hits)} source items (must match 1): '{q[:50]}'")
            claimed_cnt = exempt_cnt = 0
            uncovered: list[str] = []
            for b_ver, b_raw, b_norm in bullets:
                if any(q in b_norm and (c_ver in (None, b_ver)) for c_ver, q in src_passing):
                    claimed_cnt += 1
                elif any(ex_q in b_norm and (ex_ver in (None, b_ver)) for ex_ver, ex_q in valid_exempts):
                    exempt_cnt += 1
                else:
                    uncovered.append(f"[{b_ver or '?'}] {b_raw[:85]}...")

            if uncovered:
                errs.append(f"{len(uncovered)} uncovered source item(s): " + " | ".join(uncovered[:5]))
            failed += bool(errs)
            summary = f"{claimed_cnt} claimed + {exempt_cnt} exempt = {len(bullets)} source items"
            print(
                f"  [{'FAIL' if errs else 'PASS'}] coverage:{cov['id']} ({summary})"
                + (f"  -> {'; '.join(errs)}" if errs else "")
            )

    print(f"\n{total - failed}/{total} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
