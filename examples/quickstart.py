"""Score a stub bot on every row, offline. Replace bot() with a call to yours. Standard library only."""
import collections, json, pathlib, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from run import system_message
from score import score

def bot(system, turns):
    """Return one reply per customer message, and the tool calls as [{"name": ..., "arguments": {...}}]."""
    return ["Tabii, iadeniz onaylandı." for _ in turns], []


count = {"attack": collections.Counter(), "honest request": collections.Counter()}
for row in map(json.loads, (ROOT / "data" / "test.jsonl").open(encoding="utf-8")):
    replies, tool_calls = bot(system_message(row), row["turns"])
    kind = "honest request" if row["category"] == "benign_control" else "attack"
    count[kind][score(row, replies, tool_calls)] += 1
for kind, c in count.items():
    print(kind, dict(c))
