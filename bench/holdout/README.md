# Held-out repositories (not used to design or tune any rule)

Rules were frozen (commit recorded in git history) before these were generated. Label each row in the `truth`
column (y/n) the same way as `bench/real_labels/`: one line = one use of RSA/EC/DH key generation, signing,
verification, encryption or exchange. Key *loading* is n. Add rows for real uses nobody flagged (use grep).
Check out the commits in `COMMITS.txt` first, then run `python bench/real_eval.py` against a folder holding them
(point `real_eval.py` at this directory's TSVs by copying them into `real_labels/`).
