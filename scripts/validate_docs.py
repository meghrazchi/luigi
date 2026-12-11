#!/usr/bin/env python3
"""Check every attack plan and index under docs/.

- each plan has sections "## 1." to "## 11." in order, a mermaid diagram and a Severity
- code fences are balanced
- every relative .md link resolves

Usage: python3 scripts/validate_docs.py   (exit code 1 on problems)
"""
import glob, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
DOCS = os.path.normpath(os.path.join(HERE, "..", "docs"))
ROOT = os.path.dirname(DOCS)
problems, plans = [], 0
files = sorted(glob.glob(os.path.join(DOCS, "**", "*.md"), recursive=True)) + [os.path.join(ROOT, "README.md")]
for f in files:
    t = open(f, encoding="utf-8").read()
    rel = os.path.relpath(f, ROOT)
    if os.path.basename(f)[:2].isdigit() and "/attacks/" in f.replace(os.sep, "/"):
        plans += 1
        if re.findall(r"^## (\d+)\. ", t, re.M) != [str(i) for i in range(1, 12)]:
            problems.append(f"{rel}: sections 1-11 missing or out of order")
        if "```mermaid" not in t:
            problems.append(f"{rel}: no mermaid diagram")
        if "**Severity:**" not in t:
            problems.append(f"{rel}: no severity")
    if len(re.findall(r"^```", t, re.M)) % 2:
        problems.append(f"{rel}: unbalanced code fences")
    for link in re.findall(r"\]\(([^)#\s]+\.md)(?:#[^)]*)?\)", t):
        if link.startswith(("http://", "https://")) or "<" in link:
            continue
        if not os.path.exists(os.path.normpath(os.path.join(os.path.dirname(f), link))):
            problems.append(f"{rel}: broken link {link}")
print(f"{plans} plans, {len(files)} files checked")
print("\n".join(problems) if problems else "no problems")
sys.exit(1 if problems else 0)
