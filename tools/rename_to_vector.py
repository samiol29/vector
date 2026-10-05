#!/usr/bin/env python3
"""Prepared (NOT yet applied) naming normalisation: Mission Control / mc -> Vector / vector.
Usage: tools/rename_to_vector.py [--apply] <file>...   (default: dry run, prints counts + residual 'mc'/'MC' tokens for manual review)"""
import re, sys
RULES = [  # ordered; most specific first
 (r"Claude Mission Control", "Vector"), (r"Mission Control", "Vector"), (r"mission-control", "vector"),
 (r"/usr/local/bin/mc\b", "/usr/local/bin/vector"),
 (r"dev\.missioncontrol\.", "dev.vector."), (r"MissionControl", "Vector"), (r"missioncontrol", "vector"),
 (r"\bMCKit\b", "VectorKit"), (r"\bMC_", "VECTOR_"),
 (r"\bmc://", "vector://"), (r"\bmc\.event/1", "vector.event/1"), (r"\bmc\.decision\b", "vector.decision"), (r"\bmc\.admin\b", "vector.admin"),
 (r"\bmc-(pair|session|push)-v1\b", r"vector-\1-v1"), (r"\bmc\.sock\b", "vector.sock"), (r"\bmc\.refresh\b", "vector.refresh"), (r"\.mc-present\b", ".vector-present"), (r"\.mc-backup-", ".vector-backup-"),
 (r"(?<![\w./-])mc(?=\s+(hook|daemon|install|uninstall|apns|pair|devices|doctor|status|audit|checks|lockdown)\b)", "vector"),
 (r"`mc`", "`vector`"), (r"\bmc\b(?= binary| \(| —)", "vector"),
 (r"grep mc\b", "grep vector"), (r'"mc": \{', '"vector": {'), (r"cmd/mc/", "cmd/vector/"), (r"dist/mc\b", "dist/vector"),
 (r"\bMC\b", "Vector"),
]
apply = "--apply" in sys.argv
for path in [a for a in sys.argv[1:] if not a.startswith("--")]:
    t = open(path).read(); n = 0
    for pat, rep in RULES:
        t, k = re.subn(pat, rep, t); n += k
    print(f"{path}: {n} replacements")
    for i, l in enumerate(t.split("\n"), 1):
        if re.search(r"\bmc\b|\bMC\b|\bMission\b|\bmc-", l): print(f"  residual L{i}: {l.strip()[:140]}")
    if apply: open(path, "w").write(t)
