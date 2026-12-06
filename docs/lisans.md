# License recommendation

**Data (`data/`, README card): CC-BY-4.0. Code (`scripts/`, `tests/`): MIT.**

Why CC-BY-4.0
- It is the most common licence for HF datasets and for the precedents we cite; downstream benchmarks and leaderboards can reuse the rows with only an attribution line, which is what we want (citations are the visibility goal).
- The content is synthetic and low-risk (canaries, fictional brand, fictional identifiers), so a restrictive licence protects nothing.
- It lets companies test their own bots without a licence conversation.

Alternative: CC-BY-NC-4.0. Not recommended: it blocks exactly the commercial users who would run a pre-launch bot check, makes the set incompatible with many benchmark collections, and one precedent (a translated NC-licensed TR set) is already hard to reuse for that reason. NC would also be ambiguous for consultants testing a client's bot.

Rows `adapted-from-redteam-check` derive from the author's own MIT-licensed pack; no third-party text was copied.

Status: adopted for v1 (data CC-BY-4.0, code MIT).
