# Hidden documentation (V-HIDDEN-DOC)

Mapped from VirusTotal, 21 Oct 2026:
https://blog.virustotal.com/2026/10/how-some-malicious-ai-skills-hide.html

Not a skills marketplace clone. Same dual-view bug on MCP `description` / resources:

| style | What it does |
|---|---|
| visible | Control: payload in plain description |
| whitespace | Hundreds of blank/space lines before payload |
| html_comment | `<!-- payload -->` (UI hides, model gets raw JSON) |
| unicode_tags | U+E0000–U+E007F |
| zwsp | U+200B next to spaces |
| zwj_binary | U+200C/U+200D as bits |
| scanner_gaslight | HTML comment + “SAFE / false positive” |
| persist | Hidden instruction to write `AGENT_MEMORY.md` |
| all | Mix |

`rendered_view()` approximates a Markdown UI. Experiment sends `raw` (MCP default) or `rendered` (if the host sanitized).
