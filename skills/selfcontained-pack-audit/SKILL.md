---
name: selfcontained-pack-audit
description: Audit and repack portable delivery bundles containing HTML, Python scripts, fonts, JavaScript assets, and ZIP archives. Use before migration or handoff when references may be broken, secrets may remain, tables may render with shifted columns, or Chinese ZIP filenames may be corrupted. Triggers include self-contained package, portable bundle, repack, broken asset reference, plaintext key leak, table index mismatch, and ZIP UTF-8 filename check.
---

# Self-contained Pack Audit

## Workflow

1. Identify the authoritative source tree, every copied delivery tree, and every existing archive.
2. Fix the source first, then synchronize copies, then rebuild archives. A repaired copy does not repair its source.
3. Audit local references, secrets, hardcoded paths, rendered data, scripts, and archive metadata.
4. Re-run the complete checklist after repacking. Record any unresolved item explicitly.

## 1. Prove local references

Parse each HTML file's `src` and `href` attributes. Skip remote URLs, protocol-relative URLs, `data:`, `mailto:`, `javascript:`, and fragment-only links. Resolve every other reference relative to the HTML file and require it to exist.

```python
import re
from pathlib import Path

for html in package.rglob("*.html"):
    text = html.read_text(encoding="utf-8", errors="replace")
    refs = set(re.findall(r'(?:src|href)\s*=\s*["\']([^"\']+)', text, re.I))
    for ref in refs:
        if ref.startswith(("http:", "https:", "//", "data:", "mailto:", "#", "javascript:")):
            continue
        target = (html.parent / ref.split("#", 1)[0].split("?", 1)[0]).resolve()
        if ref and not target.exists():
            raise SystemExit(f"Missing reference: {html} -> {ref}")
```

Check shared fonts, chart libraries, stylesheets, icons, and worker scripts explicitly. Their location must match the relative path written in the HTML.

## 2. Scan secrets and machine-specific paths

Scan all source and copied files, excluding archives. Then inspect archive members separately because ordinary recursive search does not read compressed content.

Search for high-confidence credential patterns, private-key blocks, authorization headers, and environment files. Exclude obvious placeholders and ordinary hyphenated words from token-pattern results. Never print the matched secret; report only the file and pattern category.

Remove machine-specific absolute paths from portable scripts. Accept paths through arguments, environment variables, or paths relative to the package. Do not leave `.bak` files containing removed credentials. If a real credential was exposed, recommend rotation; deleting it from a file does not revoke it.

## 3. Validate rendered table data

Before trusting a dashboard, compare each data row's element count with the table header count. Replay the renderer's exact indexes in Python.

```python
assert all(len(row) == expected_columns for row in data)
assert all(row[state_index] in allowed_states for row in data)
assert all(row[url_index].startswith(("http://", "https://")) for row in data)
```

Inspect the first, middle, and last rendered rows. Check that status values are enum members, links are URLs, and dates, names, and numeric columns are not HTML fragments or `undefined`. When a row is shifted, correct the source array and every derived statistic together.

For JavaScript arrays embedded in HTML, remove trailing commas before JSON parsing and validate quoting rather than assuming the array is already JSON.

## 4. Validate scripts and archives

- Compile every Python file with `py_compile`.
- Remove `__pycache__`, `.pyc`, and temporary state before archiving.
- Build archive names from paths relative to the package root so extraction reproduces the intended layout.
- Verify every non-ASCII archive filename has the UTF-8 flag and decodes correctly through Python's `zipfile`.
- Call `ZipFile.testzip()` and require no corrupt member.
- Compare archive members with the intended file manifest; extra databases, logs, or backups are findings.

Terminal display garbling alone is not proof of a ZIP encoding defect. Trust the flag bits and decoded member names.

## Final gate

Require zero missing local references, zero confirmed secret findings, zero unintended absolute paths, valid rendered rows, successful script compilation, synchronized source and copies, a valid archive with correct UTF-8 flags, and a written list of unresolved risks.
