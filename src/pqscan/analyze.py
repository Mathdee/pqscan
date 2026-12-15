"""Syntax-tree analysis (tree-sitter) for Python and JavaScript/TypeScript.

Each adapter turns a source file into a list of CallSite objects: every call (or `new`) expression
with its import-resolved dotted name and literal arguments. Comments, docstrings, string contents and
identifiers are never call expressions, so they can't produce findings.
"""
from __future__ import annotations

from dataclasses import dataclass, field

import tree_sitter_javascript as tsjs
import tree_sitter_python as tspy
import tree_sitter_typescript as tsts
from tree_sitter import Language, Node, Parser

_PARSERS: dict[str, Parser] = {}


def _parser(kind: str) -> Parser:
    p = _PARSERS.get(kind)
    if p is None:
        lang = {
            "python": tspy.language,
            "javascript": tsjs.language,
            "typescript": tsts.language_typescript,
            "tsx": tsts.language_tsx,
        }[kind]()
        p = Parser(Language(lang))
        _PARSERS[kind] = p
    return p


@dataclass
class ArgVal:
    strs: list[str] = field(default_factory=list)
    num: int | None = None
    props: dict[str, ArgVal] = field(default_factory=dict)
    resolved: bool = False


@dataclass
class CallSite:
    fqn: str | None
    chain: str | None
    method: str
    line: int
    end_line: int
    col: int
    args: list[ArgVal]
    kwargs: dict[str, ArgVal]
    dead: bool = False
    ignored: bool = False
    kind: str = "call"  # "call", or "ref" for an attribute reference such as `lib.RS256` that is not called
    outer_method: str | None = None  # method name of the call this one is an argument of (Python only)
    outer_line: int = 0
    outer_col: int = 0
    arg_texts: list[str] = field(default_factory=list)  # source text of positional args (Python only)


def _t(n: Node) -> str:
    return n.text.decode("utf-8", "replace")


def _walk(root: Node):
    stack = [root]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.children))


def _merge(vals: list[ArgVal]) -> ArgVal:
    out = ArgVal(resolved=bool(vals))
    for v in vals:
        out.strs += v.strs
        out.resolved = out.resolved and v.resolved
        if out.num is None:
            out.num = v.num
    return out


def _to_int(s: str) -> int | None:
    try:
        return int(s.replace("_", ""), 0)
    except ValueError:
        try:
            return int(float(s))
        except ValueError:
            return None


def _resolve_parts(parts: list[str] | None, aliases: dict[str, str]) -> str | None:
    if not parts or parts[0] not in aliases:
        return None
    return ".".join([aliases[parts[0]], *parts[1:]])


def _is_ignored(lines: list[str], line_idx: int) -> bool:
    for i in (line_idx, line_idx - 1):
        if 0 <= i < len(lines) and "pqscan: ignore" in lines[i]:
            return True
    return False


# --------------------------------------------------------------------------- Python

def _py_str(node: Node) -> str | None:
    if node.type != "string":
        return None
    if any(c.type == "interpolation" for c in node.children):
        return None
    return "".join(_t(c) for c in node.children if c.type in ("string_content", "escape_sequence"))


def _anchor(n: Node, fn: Node, prop_field: str) -> tuple[int, int]:
    """(row, col) to report for a call: the method name for fluent chains spanning lines, else the call start."""
    prop = fn.child_by_field_name(prop_field) if fn.type in ("attribute", "member_expression") else None
    if prop is not None and prop.start_point[0] != n.start_point[0]:
        return prop.start_point
    return n.start_point


def _py_chain(node: Node | None) -> list[str] | None:
    if node is None:
        return None
    if node.type == "identifier":
        return [_t(node)]
    if node.type == "attribute":
        base = _py_chain(node.child_by_field_name("object"))
        attr = node.child_by_field_name("attribute")
        if base is None or attr is None:
            return None
        return [*base, _t(attr)]
    return None


def _py_val(node: Node | None, consts: dict[str, ArgVal], depth: int = 0) -> ArgVal:
    if node is None or depth > 4:
        return ArgVal()
    t = node.type
    if t == "string":
        s = _py_str(node)
        return ArgVal(strs=[s], resolved=True) if s is not None else ArgVal()
    if t == "integer":
        return ArgVal(num=_to_int(_t(node)), resolved=True)
    if t == "identifier":
        return consts.get(_t(node), ArgVal())
    if t == "parenthesized_expression" and node.named_children:
        return _py_val(node.named_children[0], consts, depth + 1)
    if t in ("list", "tuple", "set"):
        return _merge([_py_val(c, consts, depth + 1) for c in node.named_children if c.type != "comment"])
    if t == "call":
        ch = _py_chain(node.child_by_field_name("function"))
        return ArgVal(strs=[ch[-1]], resolved=True) if ch else ArgVal()
    if t == "attribute":
        a = node.child_by_field_name("attribute")
        return ArgVal(strs=[_t(a)], resolved=True) if a is not None else ArgVal()
    return ArgVal()


def _py_imports(root: Node) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for n in _walk(root):
        if n.type == "import_statement":
            for c in n.named_children:
                if c.type == "dotted_name":
                    top = _t(c).split(".")[0]
                    aliases[top] = top
                elif c.type == "aliased_import":
                    name, alias = c.child_by_field_name("name"), c.child_by_field_name("alias")
                    if name is not None and alias is not None:
                        aliases[_t(alias)] = _t(name)
        elif n.type == "import_from_statement":
            mod = n.child_by_field_name("module_name")
            if mod is None or mod.type == "relative_import":
                continue
            m = _t(mod)
            for c in n.children_by_field_name("name"):
                if c.type == "dotted_name":
                    aliases[_t(c)] = f"{m}.{_t(c)}"
                elif c.type == "aliased_import":
                    name, alias = c.child_by_field_name("name"), c.child_by_field_name("alias")
                    if name is not None and alias is not None:
                        aliases[_t(alias)] = f"{m}.{_t(name)}"
    return aliases


def _py_consts(root: Node) -> dict[str, ArgVal]:
    consts: dict[str, ArgVal] = {}
    for stmt in root.named_children:
        if stmt.type != "expression_statement" or not stmt.named_children:
            continue
        a = stmt.named_children[0]
        if a.type != "assignment":
            continue
        left, right = a.child_by_field_name("left"), a.child_by_field_name("right")
        if left is not None and left.type == "identifier" and right is not None:
            v = _py_val(right, consts)
            if v.resolved:
                consts[_t(left)] = v
    return consts


def _py_dead(node: Node) -> bool:
    child, p = node, node.parent
    while p is not None:
        if p.type in ("if_statement", "while_statement"):
            cond = p.child_by_field_name("condition")
            if cond is not None and _t(cond).strip() in ("False", "0"):
                body = p.child_by_field_name("consequence") or p.child_by_field_name("body")
                if body is not None and body.id == child.id:
                    return True
        child, p = p, p.parent
    return False


def _py_outer(n: Node) -> tuple[str | None, int, int]:
    """(method, line, col) of the nearest call that has `n` inside its argument list."""
    p = n.parent
    while p is not None:
        if p.type == "call":
            args = p.child_by_field_name("arguments")
            fn = p.child_by_field_name("function")
            if args is not None and fn is not None and args.start_byte <= n.start_byte < args.end_byte:
                if fn.type == "attribute":
                    method = _t(fn.child_by_field_name("attribute"))
                elif fn.type == "identifier":
                    method = _t(fn)
                else:
                    return None, 0, 0
                row, col = _anchor(p, fn, "attribute")
                return method, row + 1, col + 1
        p = p.parent
    return None, 0, 0


def analyze_python(src: bytes, ref_names: frozenset[str] | set[str] = frozenset()) -> list[CallSite]:
    tree = _parser("python").parse(src)
    root = tree.root_node
    lines = src.decode("utf-8", "replace").splitlines()
    aliases, consts = _py_imports(root), _py_consts(root)
    out: list[CallSite] = []
    for n in _walk(root):
        if n.type == "attribute" and ref_names:
            attr = n.child_by_field_name("attribute")
            parent = n.parent
            is_callee = parent is not None and parent.type == "call" and parent.child_by_field_name("function") == n
            if attr is not None and _t(attr) in ref_names and not is_callee:
                parts = _py_chain(n)
                fqn = _resolve_parts(parts, aliases)
                if fqn:
                    out.append(CallSite(
                        fqn=fqn, chain=".".join(parts), method=_t(attr), line=n.start_point[0] + 1,
                        end_line=n.end_point[0] + 1, col=n.start_point[1] + 1, args=[], kwargs={},
                        dead=_py_dead(n), ignored=_is_ignored(lines, n.start_point[0]), kind="ref"))
            continue
        if n.type != "call":
            continue
        fn = n.child_by_field_name("function")
        if fn is None:
            continue
        parts = _py_chain(fn)
        if fn.type == "attribute":
            method = _t(fn.child_by_field_name("attribute"))
        elif fn.type == "identifier":
            method = _t(fn)
        else:
            continue
        args: list[ArgVal] = []
        kwargs: dict[str, ArgVal] = {}
        arglist = n.child_by_field_name("arguments")
        if arglist is not None and arglist.type == "argument_list":
            for a in arglist.named_children:
                if a.type == "comment":
                    continue
                if a.type == "keyword_argument":
                    k, v = a.child_by_field_name("name"), a.child_by_field_name("value")
                    if k is not None:
                        kwargs[_t(k)] = _py_val(v, consts)
                elif a.type in ("list_splat", "dictionary_splat"):
                    args.append(ArgVal())
                else:
                    args.append(_py_val(a, consts))
        row, col = _anchor(n, fn, "attribute")
        o_method, o_line, o_col = _py_outer(n)
        texts = [_t(a) for a in (arglist.named_children if arglist is not None and arglist.type == "argument_list" else [])
                 if a.type not in ("comment", "keyword_argument")]
        out.append(CallSite(
            fqn=_resolve_parts(parts, aliases), chain=".".join(parts) if parts else None, method=method,
            line=row + 1, end_line=n.end_point[0] + 1, col=col + 1,
            args=args, kwargs=kwargs, dead=_py_dead(n), ignored=_is_ignored(lines, row),
            outer_method=o_method, outer_line=o_line, outer_col=o_col, arg_texts=texts))
    return out


# --------------------------------------------------------------------------- JavaScript / TypeScript

_JS_WRAPPERS = {"as_expression", "satisfies_expression", "parenthesized_expression", "non_null_expression",
                "await_expression", "type_assertion"}


def _unwrap(n: Node | None) -> Node | None:
    while n is not None and n.type in _JS_WRAPPERS and n.named_children:
        n = n.named_children[0]
    return n


def _js_str(node: Node) -> str | None:
    if node.type == "string":
        return "".join(_t(c) for c in node.children if c.type in ("string_fragment", "escape_sequence"))
    if node.type == "template_string":
        if any(c.type == "template_substitution" for c in node.children):
            return None
        return "".join(_t(c) for c in node.children if c.type in ("string_fragment", "escape_sequence"))
    return None


def _js_chain(node: Node | None) -> list[str] | None:
    node = _unwrap(node)
    if node is None:
        return None
    if node.type in ("identifier", "this"):
        return [_t(node)]
    if node.type == "member_expression":
        base = _js_chain(node.child_by_field_name("object"))
        prop = node.child_by_field_name("property")
        if base is None or prop is None:
            return None
        return [*base, _t(prop)]
    if node.type == "subscript_expression":  # obj['name'] with a literal key
        base = _js_chain(node.child_by_field_name("object"))
        idx = node.child_by_field_name("index")
        key = _js_str(idx) if idx is not None and idx.type == "string" else None
        return [*base, key] if base is not None and key else None
    return None


def _js_val(node: Node | None, consts: dict[str, Node], depth: int = 0) -> ArgVal:
    node = _unwrap(node)
    if node is None or depth > 4:
        return ArgVal()
    t = node.type
    if t in ("string", "template_string"):
        s = _js_str(node)
        return ArgVal(strs=[s], resolved=True) if s is not None else ArgVal()
    if t == "number":
        return ArgVal(num=_to_int(_t(node)), resolved=True)
    if t == "identifier":
        c = consts.get(_t(node))
        return _js_val(c, consts, depth + 1) if c is not None else ArgVal()
    if t == "array":
        return _merge([_js_val(c, consts, depth + 1) for c in node.named_children if c.type != "comment"])
    if t == "object":
        out = ArgVal(resolved=True)
        for c in node.named_children:
            if c.type == "pair":
                k, v = c.child_by_field_name("key"), c.child_by_field_name("value")
                if k is None:
                    continue
                key = _js_str(k) if k.type == "string" else _t(k)
                if key is not None:
                    out.props[key] = _js_val(v, consts, depth + 1)
            elif c.type == "shorthand_property_identifier":
                out.props[_t(c)] = _js_val(c, consts, depth + 1) if _t(c) in consts else ArgVal()
        return out
    if t == "member_expression":
        p = node.child_by_field_name("property")
        return ArgVal(strs=[_t(p)], resolved=True) if p is not None else ArgVal()
    return ArgVal()


def _norm_module(m: str) -> str:
    return m[5:] if m.startswith("node:") else m


def _require_module(node: Node | None) -> str | None:
    node = _unwrap(node)
    if node is None or node.type != "call_expression":
        return None
    fn = node.child_by_field_name("function")
    args = node.child_by_field_name("arguments")
    if fn is None or _t(fn) != "require" or args is None or not args.named_children:
        return None
    s = _js_str(args.named_children[0])
    return _norm_module(s) if s is not None else None


def _js_imports(root: Node) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for n in _walk(root):
        if n.type == "import_statement":
            src = n.child_by_field_name("source")
            mod = _js_str(src) if src is not None else None
            if mod is None:
                continue
            mod = _norm_module(mod)
            for clause in n.named_children:
                if clause.type != "import_clause":
                    continue
                for c in clause.named_children:
                    if c.type == "identifier":
                        aliases[_t(c)] = mod
                    elif c.type == "namespace_import":
                        ids = [x for x in c.named_children if x.type == "identifier"]
                        if ids:
                            aliases[_t(ids[0])] = mod
                    elif c.type == "named_imports":
                        for sp in c.named_children:
                            if sp.type != "import_specifier":
                                continue
                            name, alias = sp.child_by_field_name("name"), sp.child_by_field_name("alias")
                            if name is not None:
                                aliases[_t(alias or name)] = f"{mod}.{_t(name)}"
        elif n.type == "variable_declarator":
            name, value = n.child_by_field_name("name"), _unwrap(n.child_by_field_name("value"))
            if name is None or value is None:
                continue
            mod = _require_module(value)
            member = None
            if mod is None and value.type == "member_expression":
                mod = _require_module(value.child_by_field_name("object"))
                p = value.child_by_field_name("property")
                member = _t(p) if p is not None else None
            if mod is None:
                continue
            if name.type == "identifier":
                aliases[_t(name)] = f"{mod}.{member}" if member else mod
            elif name.type == "object_pattern" and not member:
                for c in name.named_children:
                    if c.type == "shorthand_property_identifier_pattern":
                        aliases[_t(c)] = f"{mod}.{_t(c)}"
                    elif c.type == "pair_pattern":
                        k, v = c.child_by_field_name("key"), c.child_by_field_name("value")
                        if k is not None and v is not None and v.type == "identifier":
                            aliases[_t(v)] = f"{mod}.{_t(k)}"
    return aliases


def _js_consts(root: Node) -> dict[str, Node]:
    consts: dict[str, Node] = {}
    for stmt in root.named_children:
        decl = stmt
        if stmt.type == "export_statement":
            decl = next((c for c in stmt.named_children if c.type == "lexical_declaration"), stmt)
        if decl.type != "lexical_declaration":
            continue
        for d in decl.named_children:
            if d.type == "variable_declarator":
                name, value = d.child_by_field_name("name"), d.child_by_field_name("value")
                if name is not None and name.type == "identifier" and value is not None:
                    consts[_t(name)] = value
    return consts


def _js_dead(node: Node) -> bool:
    child, p = node, node.parent
    while p is not None:
        if p.type == "if_statement":
            cond = p.child_by_field_name("condition")
            if cond is not None and _t(cond).strip() in ("(false)", "(0)"):
                body = p.child_by_field_name("consequence")
                if body is not None and body.id == child.id:
                    return True
        child, p = p, p.parent
    return False


def analyze_js(src: bytes, kind: str = "javascript") -> list[CallSite]:
    tree = _parser(kind).parse(src)
    root = tree.root_node
    lines = src.decode("utf-8", "replace").splitlines()
    aliases, consts = _js_imports(root), _js_consts(root)
    out: list[CallSite] = []
    for n in _walk(root):
        if n.type == "call_expression":
            fn = n.child_by_field_name("function")
        elif n.type == "new_expression":
            fn = n.child_by_field_name("constructor")
        else:
            continue
        fn = _unwrap(fn)
        if fn is None:
            continue
        parts = _js_chain(fn)
        if fn.type == "member_expression":
            p = fn.child_by_field_name("property")
            method = _t(p) if p is not None else ""
        elif fn.type == "identifier":
            method = _t(fn)
        elif fn.type == "subscript_expression" and parts:
            method = parts[-1]
        else:
            continue
        args: list[ArgVal] = []
        kwargs: dict[str, ArgVal] = {}
        arglist = n.child_by_field_name("arguments")
        if arglist is not None:
            for a in arglist.named_children:
                if a.type == "comment":
                    continue
                if a.type == "spread_element":
                    args.append(ArgVal())
                    continue
                v = _js_val(a, consts)
                args.append(v)
                kwargs.update(v.props)
        row, col = _anchor(n, fn, "property")
        out.append(CallSite(
            fqn=_resolve_parts(parts, aliases), chain=".".join(parts) if parts else None, method=method,
            line=row + 1, end_line=n.end_point[0] + 1, col=col + 1,
            args=args, kwargs=kwargs, dead=_js_dead(n), ignored=_is_ignored(lines, row)))
    return out
