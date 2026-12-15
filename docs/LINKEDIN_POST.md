# LinkedIn post (real-repo numbers, honest version)

NIST says RSA and elliptic-curve crypto is deprecated after 2030, but most teams can't say where it lives in their code.

I built pqscan, an MCP server that lets your coding agent find quantum-vulnerable crypto in Python and JS/TS, rank it by "harvest now, decrypt later" risk, and suggest a NIST post-quantum fix.

How I tested it: my own synthetic benchmark said 97% recall. Then I hand-labeled 203 real uses of RSA/EC/DH across 7 open-source repos (paramiko, certbot, sigstore-python and others). Real result: 90% precision but only 36% recall. A keyword scanner had 19% precision on the same data.

I broke the misses down, fixed the biggest causes, and got to 95% precision and 69% recall. That second number is measured on the same repos I tuned on, so I'm labeling 3 fresh repos to get an honest one.

Repo, labels and the full error breakdown: [link]

#postquantum #cryptography #MCP #opensource

---

Rules: do not call a real project "vulnerable" in public. If the scanner finds risky crypto in someone else's repo, open a polite issue there instead.

# Resume line

Built an MCP server for AI coding agents that finds quantum-vulnerable cryptography via tree-sitter; hand-labeled 203 uses across 7 open-source repos to measure it, raised recall from 36% to 69% at 95% precision (keyword scanner: 19% precision), and prepared a held-out set to check for overfitting.

# Interview story (Situation, Action, Result)

NIST set 2030 and 2035 deadlines for RSA and elliptic-curve crypto, and existing scanners mostly match text. I parsed code into syntax trees and ranked findings by harvest-now-decrypt-later risk. My synthetic benchmark said 97% recall, so I did not trust it: I hand-labeled 203 uses across 7 real repos and recall was 36% while precision stayed at 90%. I categorised the misses (untyped sign/verify calls, libraries without rules, hand-written Diffie-Hellman), fixed them with scoped rules and tests, and got to 69% recall at 95% precision. Because I tuned on those same repos, I flagged the result as in-sample and set aside three untouched repos to measure honestly.
