#!/usr/bin/env python3
"""usage: python triage.py <skill_id> <finding.json>   (env: OLLAMA_URL, MODEL)"""
import json, os, sys, urllib.request
from pathlib import Path

SKILLS = Path(__file__).parent / "skills"

def triage(skill_id, finding):
    index = json.loads((SKILLS / "index.json").read_text())
    if skill_id not in index:  # allowlist: no path traversal
        raise ValueError(f"unknown skill_id: {skill_id}")
    data = json.dumps(finding)
    if len(data) > 8000:
        raise ValueError("finding too large, trim request/response first")
    payload = {
        "model": os.environ["MODEL"], "stream": False, "format": "json",
        "options": {"num_ctx": 8192, "num_predict": 600, "temperature": 0.1},
        "messages": [
            {"role": "system", "content": (SKILLS / index[skill_id]["file"]).read_text(encoding="utf-8")},
            {"role": "user", "content": "FINDING:\n" + data}],
    }
    req = urllib.request.Request(os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434") + "/api/chat",
                                 json.dumps(payload).encode(), {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=900) as r:
        out = json.loads(json.load(r)["message"]["content"])
    if out.get("verdict") not in ("likely_true", "likely_false", "needs_manual_check"):
        out["verdict"] = "needs_manual_check"
    return out

if __name__ == "__main__":
    print(json.dumps(triage(sys.argv[1], json.loads(Path(sys.argv[2]).read_text())), indent=2))
