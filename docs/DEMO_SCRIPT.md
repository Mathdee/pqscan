# 60-second demo script

Setup (before recording): `claude mcp add pqscan -- uvx --from git+https://github.com/Mathdee/pqscan pqscan-mcp`, then open Claude Code in `demo/`.

| Time | Screen | Say / type |
|---|---|---|
| 0:00 | Claude Code in `demo/app/server.py`, cursor on the `# NOTE: ... rsa.generate_private_key(...)` comment | "This file has a comment and a variable that mention RSA. A regex scanner flags both." |
| 0:10 | Type: `Is this repo quantum-safe? Rank what to fix first.` | Agent calls `scan_repo` |
| 0:20 | Findings list: ECDH key exchange first (high), RSA-OAEP (high), JWT RS256 (medium) | "It ignored the comment and the variable, and ranked key exchange first because recorded traffic can be decrypted later." |
| 0:35 | Type: `Explain the top one and fix it.` | Agent calls `explain_finding` then `propose_fix` |
| 0:50 | Hybrid X25519 + ML-KEM-768 template appears | "The fix is a template tested against the real library, and it says so." |
| 0:58 | Repo URL on screen | Done |

`docs/demo-transcript.txt` is the real output of the same four tool calls, if you want to check what the agent will see.
