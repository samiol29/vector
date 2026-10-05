"""THROWAWAY Phase 0: turn raw hookdump NDJSON logs into redacted fixtures (hook stdin objects only).
Redaction is structural: key sets and value types are preserved; content is replaced by placeholders.
Usage: make_fixtures.py <raw_dir> <out_dir> <claude_version>"""
import json, os, re, sys, glob, collections

raw_dir, out_dir, ver = sys.argv[1:4]
HOME = os.path.expanduser("~")
ids = collections.defaultdict(dict)
def stable(kind, v, fmt):
    d = ids[kind]
    if v not in d: d[v] = fmt.format(len(d) + 1)
    return d[v]
CONTENT_KEYS = {"prompt", "last_assistant_message", "tool_response", "agent_transcript_path_content"}
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
def clean_str(k, s):
    if k == "session_id" or k == "prompt_id": return stable("uuid", s, "00000000-0000-4000-8000-{:012d}")
    if k == "tool_use_id": return stable("toolu", s, "toolu_REDACTED{:02d}")
    if k == "agent_id": return stable("agent", s, "a{:016d}")
    if k in ("transcript_path", "agent_transcript_path"): return "/Users/USER/.claude/projects/-redacted-project/REDACTED_SESSION.jsonl"
    if k == "scratchpad_dir": return "/tmp/claude-redacted/scratchpad"
    if k in ("cwd", "old_cwd", "new_cwd") and "scratchpad/proj" in s: return "/tmp/vector-spike/proj"
    s = s.replace(HOME, "/Users/USER")
    s = re.sub(r"/private/tmp/claude-501/\S*?scratchpad/proj", "/tmp/vector-spike/proj", s)
    return UUID.sub("00000000-0000-4000-8000-000000000000", s)
def walk(k, v):
    if isinstance(v, dict):
        if k in CONTENT_KEYS: return {kk: walk(kk, vv) if not isinstance(vv, str) else f"«redacted:{len(vv)} chars»" for kk, vv in v.items()}
        return {kk: walk(kk, vv) for kk, vv in v.items()}
    if isinstance(v, list): return [walk(k, x) for x in v]
    if isinstance(v, str):
        if k in CONTENT_KEYS: return f"«redacted:{len(v)} chars»"
        return clean_str(k, v)
    return v
# (event, variant, predicate, preferred log file stems)
WANT = [
 ("SessionStart","startup",lambda x:x.get("source")=="startup"),
 ("SessionStart","compact",lambda x:x.get("source")=="compact"),
 ("SessionStart","clear",lambda x:x.get("source")=="clear"),
 ("SessionEnd","clear",lambda x:x.get("reason")=="clear"),
 ("SessionEnd","prompt_input_exit",lambda x:x.get("reason")=="prompt_input_exit"),
 ("UserPromptSubmit","default",lambda x:True),
 ("PreToolUse","Bash",lambda x:x.get("tool_name")=="Bash"),
 ("PostToolUse","Bash",lambda x:x.get("tool_name")=="Bash"),
 ("PostToolUseFailure","Bash",lambda x:True),
 ("PermissionRequest","Bash",lambda x:True),
 ("Notification","permission_prompt",lambda x:x.get("notification_type")=="permission_prompt"),
 ("Notification","idle_prompt",lambda x:x.get("notification_type")=="idle_prompt"),
 ("Stop","default",lambda x:True),
 ("SubagentStart","general-purpose",lambda x:True),
 ("SubagentStop","real",lambda x:x.get("agent_type")),
 ("SubagentStop","internal_untyped",lambda x:x.get("agent_type")==""),
 ("CwdChanged","default",lambda x:True),
 ("PreCompact","manual",lambda x:x.get("trigger")=="manual"),
]
recs = []
for f in sorted(glob.glob(f"{raw_dir}/*.ndjson")):
    for l in open(f):
        r = json.loads(l)
        if isinstance(r["raw"], dict) and r.get("phase", "end") in ("end", "start"): recs.append(r)
os.makedirs(f"{out_dir}", exist_ok=True)
manifest = {"claude_code_version": ver, "generated_from": "Phase 0 spike hookdump logs (redacted)", "fixtures": {}, "missing": []}
for ev, var, pred in WANT:
    # PermissionRequest: prefer the 'start' record; others: first match
    c = [r for r in recs if r["event"] == ev and pred(r["raw"]) and (ev != "PermissionRequest" or r.get("phase") == "start")]
    if not c: manifest["missing"].append(f"{ev}.{var}"); continue
    name = f"{ev}.{var}.json"
    json.dump(walk(None, c[0]["raw"]), open(f"{out_dir}/{name}", "w"), indent=2, sort_keys=True); open(f"{out_dir}/{name}", "a").write("\n")
    manifest["fixtures"][name] = {"keys": sorted(c[0]["raw"].keys())}
for ev in ("StopFailure", "PermissionDenied"): manifest["missing"].append(f"{ev} (could not be induced)")
json.dump(manifest, open(f"{out_dir}/MANIFEST.json", "w"), indent=2); open(f"{out_dir}/MANIFEST.json", "a").write("\n")
print(json.dumps(manifest["missing"]), len(manifest["fixtures"]), "fixtures")
