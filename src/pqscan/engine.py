"""Rule loading and matching: CallSite + rule data -> match results."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources

from .analyze import ArgVal, CallSite


@lru_cache(maxsize=1)
def load_rules() -> list[dict]:
    data = json.loads(resources.files("pqscan").joinpath("rules.json").read_text("utf-8"))
    rules = data["rules"]
    ids = [r["id"] for r in rules]
    assert len(ids) == len(set(ids)), "duplicate rule id"
    for r in rules:
        for v in r.get("variants", []):
            v["_re"] = re.compile(v["regex"]) if "regex" in v else None
        if "regex" in r:
            r["_re"] = re.compile(r["regex"])
        if "unless" in r:
            r["_unless"] = re.compile(r["unless"])
    return rules


@dataclass
class Match:
    rule: dict
    algorithm: str
    usage: str
    fix: str
    confidence: str
    parameter: str | None


def _spec_value(call: CallSite, spec: dict) -> ArgVal | None:
    """Fetch the argument described by {pos, name, prop}. name may be a string or a list."""
    cand: list[ArgVal] = []
    pos = spec.get("pos")
    if pos is not None and pos < len(call.args):
        cand.append(call.args[pos])
    names = spec.get("name") or []
    for nm in [names] if isinstance(names, str) else names:
        if nm in call.kwargs:
            cand.append(call.kwargs[nm])
    prop = spec.get("prop")
    for c in cand:
        if prop:
            cur: ArgVal | None = c
            for part in prop.split("."):  # "header.alg" walks nested object literals
                cur = cur.props.get(part) if cur is not None else None
            if cur is not None:
                return cur
            if c.strs and not c.props:  # plain string where an object was allowed (WebCrypto)
                return c
            continue
        return c
    return None


def _param_str(call: CallSite, spec: dict | None) -> str | None:
    if not spec:
        return None
    v = _spec_value(call, spec)
    if v is None or not v.resolved:
        return None
    if v.num is not None:
        return str(v.num)
    return v.strs[0] if v.strs else None


def ref_names() -> frozenset[str]:
    """Last path segment of every fqn that a `ref` rule matches, so the analyzer only emits those references."""
    return frozenset(f.rsplit(".", 1)[-1] for r in load_rules() if r.get("ref")
                     for f in (*r.get("fqn", ()), *r.get("chain_suffix", ())))


def _rule_hits_call(rule: dict, call: CallSite) -> bool:
    if bool(rule.get("ref")) != (call.kind == "ref"):
        return False
    for pos, rx in (rule.get("arg_text") or {}).items():
        i = int(pos)
        if i >= len(call.arg_texts) or not re.search(rx, call.arg_texts[i]):
            return False
    if call.fqn and call.fqn in rule.get("fqn", ()):
        return True
    if call.chain:
        for suf in rule.get("chain_suffix", ()):
            if call.chain == suf or call.chain.endswith("." + suf):
                return True
    return call.method in rule.get("method", ())


def match_call(call: CallSite, language_family: str) -> list[Match]:
    out: list[Match] = []
    for rule in load_rules():
        if rule["language"] != language_family or not _rule_hits_call(rule, call):
            continue
        base_conf = rule.get("confidence", "high")
        param = _param_str(call, rule.get("detail"))
        variants = rule.get("variants")
        if not variants:
            out.append(Match(rule, rule["algorithm"], rule["usage"], rule["fix"], base_conf, param))
            continue
        arg = _spec_value(call, rule["arg"])
        if arg is None:
            continue
        hit = None
        for s in arg.strs:
            for v in variants:
                if v["_re"].search(s):
                    hit = v
                    break
            if hit:
                break
        if hit is not None:
            if hit.get("ignore"):
                continue
            out.append(Match(rule, hit["algorithm"], hit["usage"], hit["fix"], hit.get("confidence", base_conf), param))
        elif not arg.resolved and "unresolved" in rule:
            u = rule["unresolved"]
            out.append(Match(rule, u["algorithm"], u["usage"], u["fix"], u.get("confidence", "low"), param))
    return out


def match_config_line(line: str, filename_matches: callable) -> list[Match]:
    out: list[Match] = []
    for rule in load_rules():
        if rule["language"] != "config" or not filename_matches(rule["file_globs"]):
            continue
        m = rule["_re"].search(line)
        if not m:
            continue
        if "_unless" in rule and rule["_unless"].search(line):
            continue
        out.append(Match(rule, rule["algorithm"], rule["usage"], rule["fix"],
                         rule.get("confidence", "medium"), (m.groupdict().get("value") or "").strip() or None))
    return out
