#!/usr/bin/env python3
"""Rebuild docs/attacks/README.md and every docs/attacks/<NN-category>/README.md.

Scans the category folders, reads each plan's title, severity and summary, and regenerates
the catalog index and per-category indexes. A category's intro text is taken from an
optional <folder>/_intro.md (consumed on use) or kept from its existing README.md.

Usage: python3 scripts/build_indexes.py [path/to/docs/attacks]
"""
import os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
docs = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "..", "docs", "attacks")

def _catname(folder):
    rp = os.path.join(docs, folder, "README.md")
    if os.path.exists(rp):
        first = open(rp, encoding="utf-8").readline()
        if first.startswith("# "): return first[2:].strip()
    return folder[3:].replace("-", " ").capitalize()

class _Names(dict):
    def __missing__(self, k): return _catname(k)
CATNAME = _Names()

def part(folder):
    n = int(folder[:2])
    return ("Part I", "Low-level attacks") if n <= 7 else ("Part II", "Common attacks") if n <= 17 else ("Part III", "Specialized domains")

def meta(path):
    t = open(path, encoding="utf-8").read()
    title = t.split("\n", 1)[0].lstrip("# ").strip()
    sev = re.search(r"\*\*Severity:\*\*\s*([A-Za-z]+)", t)
    summ = re.search(r"## 1\. Summary\s*\n+(.+?)(?:\n\n|\n#)", t, re.S)
    s = summ.group(1).strip().replace("\n", " ") if summ else ""
    s = re.split(r"(?<=\.)\s", s)[0]
    return title, (sev.group(1) if sev else "—"), s.replace("|", "\\|")

def intro_for(folder):
    p = os.path.join(docs, folder)
    ip = os.path.join(p, "_intro.md")
    if os.path.exists(ip):
        return open(ip, encoding="utf-8").read().strip()
    rp = os.path.join(p, "README.md")
    if os.path.exists(rp):
        t = open(rp, encoding="utf-8").read()
        m = re.search(r"attacks\n\n(.*?)\n\n## Attacks in this category", t, re.S)
        if m: return m.group(1).strip()
    return ""

folders = sorted(f for f in os.listdir(docs) if os.path.isdir(os.path.join(docs, f)) and f[:2].isdigit())
cats = {}
for folder in folders:
    files = sorted(x for x in os.listdir(os.path.join(docs, folder)) if x[:2].isdigit() and x.endswith(".md"))
    cats[folder] = [(x,) + meta(os.path.join(docs, folder, x)) for x in files]

sev_count = {}
for folder, items in cats.items():
    cat = CATNAME[folder]
    intro = intro_for(folder)
    p, pl = part(folder)
    rows = [f"| [{t}]({x}) | {sv} | {s} |" for x, t, sv, s in items]
    for _, _, sv, _ in items: sev_count[sv] = sev_count.get(sv, 0) + 1
    body = (f"# {cat}\n\n[← All categories](../README.md) · {p} — {pl} · {len(items)} attacks\n\n"
            f"{intro}\n\n## Attacks in this category\n\n| Attack | Severity | Summary |\n| --- | --- | --- |\n"
            + "\n".join(rows) + "\n\n## How to use these plans\n\n"
            "Each plan follows the same structure: summary, how the attack works, an attack-and-defense "
            "diagram, threat model, defensive controls, a phased implementation plan (assess → implement → "
            "roll out), verification, detection, an incident-response playbook, and a checklist. Start with "
            "the P1 controls of the Critical and High items.\n")
    open(os.path.join(docs, folder, "README.md"), "w", encoding="utf-8").write(body)
    ip = os.path.join(docs, folder, "_intro.md")
    if os.path.exists(ip): os.remove(ip)

total = sum(len(v) for v in cats.values())
L = ["# Attack Plan Catalog", "",
     "One detailed, standalone defensive implementation plan per attack, grouped by category. "
     "Each plan has an attack-and-defense diagram, the controls to deploy with exact settings "
     "and code, rollout steps, verification, detection logic, an incident-response playbook "
     "and a checklist.", "",
     "> **Authorized use only.** These documents are for defensive security. Any offensive "
     "testing they mention is performed only against systems you own or are authorized in "
     "writing to test.", "",
     "[← Documentation home](../README.md) · "
     "[Defensive principles & checklist](../guides/defensive-principles.md) · [Program implementation & defense plan](../program/implementation-and-defense-plan.md) · [Plan template](../templates/attack-plan-template.md)", "",
     f"**{total} attack plans in {len(cats)} categories.** By severity: "
     + ", ".join(f"{k} {sev_count[k]}" for k in ["Critical", "High", "Medium", "Low"] if k in sev_count) + ".", "",
     "## Category map", "", "```mermaid", "flowchart LR", '  R["Defense plans"]',
     '  R --> P1["Part I: Low-level"]', '  R --> P2["Part II: Common"]', '  R --> P3["Part III: Specialized domains"]']
for folder, items in cats.items():
    pid = {"Part I": "P1", "Part II": "P2", "Part III": "P3"}[part(folder)[0]]
    L.append(f'  {pid} --> C{folder[:2]}["{CATNAME[folder].replace("&", "and")} ({len(items)})"]')
L += ["```", ""]
for pname in ["Part I", "Part II", "Part III"]:
    fs = [f for f in cats if part(f)[0] == pname]
    if not fs: continue
    L += [f"## {pname} — {part(fs[0])[1]}", "", "| # | Category | Attacks | Critical | High |", "| --- | --- | --- | --- | --- |"]
    for f in fs:
        it = cats[f]
        L.append(f"| {f[:2]} | [{CATNAME[f]}]({f}/README.md) | {len(it)} | "
                 f"{sum(1 for i in it if i[2]=='Critical')} | {sum(1 for i in it if i[2]=='High')} |")
    L.append("")
L += ["## All plans", ""]
for f, items in cats.items():
    L.append(f"### {f[:2]}. {CATNAME[f]}\n")
    L += [f"- [{t}]({f}/{x}) — {sv}" for x, t, sv, _ in items]
    L.append("")
open(os.path.join(docs, "README.md"), "w", encoding="utf-8").write("\n".join(L))
print("categories", len(cats), "plans", total, sev_count)
