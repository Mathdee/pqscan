# Benchmark

`corpus/` holds five small mini-repos written for this benchmark. Each line that is a real use of quantum-vulnerable public-key crypto carries an `@tp` marker, and each line that only *mentions* such crypto (comments, docstrings, variable names, strings, `AESGCM.generate_key`, a post-quantum-ready TLS config) carries `@decoy`. `build_labels.py` turns the markers into `labels.json`; `eval.py` runs the tools and scores them; `RESULTS.md` is the report.

```bash
python bench/build_labels.py
python bench/eval.py --run after
python bench/eval.py --report
```

## Labeling rules

- A **true use** is a call site (or config setting) that creates, applies or configures classical public-key crypto. Import lines are *not* uses.
- Tools get credit for any finding inside the use's line span, or on an `@alt` line (for example the constant `ALGORITHM = "RS256"` just above `jwt.encode(..., algorithm=ALGORITHM)`).
- Test, example and vendored code still count as true uses (they should be reported, ranked low). A tool that suppresses them loses recall here.
- **FP** = a finding on a line that is no labeled use. Decoy false alarms are the subset on a labeled decoy line.
- `hard=1` marks uses that need reflection or runtime data (`getattr(...)`, a key type chosen by a variable).
- `file-level P / R` scores per file instead of per line, which is fairer to tools that report one inventory entry per file.

## Tools compared

| Tool | Notes |
|---|---|
| `pqscan` | this project |
| `regex_naive` | my keyword scanner: any line mentioning an algorithm name. Loosened once after the first run because it missed camelCase API names; the change applies to the before and after runs alike |
| `regex_calls` | my stronger regex scanner: API call names and JWT algorithm ids, skips full-line comments |
| `pqc_posture` | PyPI `pqc-posture` 0.4.0 through its library API (`scan_codebase`), findings with `quantum_status != SAFE`. As installed from PyPI, its CLI fails to start (missing module `html_report`) and `use_ast=True` silently falls back to regex because `ast_analyzer` is not in the wheel |

## Why this is not yet a real-world benchmark

I wrote the corpus, so I know which tricks the syntax-tree scanner handles. Before quoting numbers publicly, replace or extend it with real repositories that use RSA or EC on purpose (and two or three that don't):

1. `git clone --depth 1 <repo> bench/real/<name>` (pick small applications, not crypto libraries; a library *implements* RSA and rarely calls it the way an app does).
2. `python bench/label_helper.py bench/real/<name> > bench/real/<name>.candidates.tsv` lists every line any tool flagged, with columns for pqscan, regex_naive and regex_calls.
3. Read each candidate in context and add `# @tp` / `# @decoy` markers to a *copy* of the repo (or write labels directly), without looking at which tool flagged it. Label lines no tool flagged, too: grep for the libraries' import names to find uses everyone missed.
4. Point `CORPUS` in `eval.py` at the labeled set and rerun. Expect lower numbers than on the synthetic corpus.

## Agent-level eval (not run)

The scanner benchmark above does not measure whether an agent does better with the MCP server connected. To measure that: pick 8 to 10 prompts such as "find all quantum-vulnerable crypto in this repo and rank what to fix first", run each in Claude Code with and without the server on the same labeled repo, and score the agent's answer against `labels.json` (found uses, invented uses). Report both numbers, with the prompts. This has not been run.
