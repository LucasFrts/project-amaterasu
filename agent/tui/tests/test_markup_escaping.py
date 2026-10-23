"""Cross-cutting guard for the C2 class of bug: a `Static.update()` call
fed a model- or remote-influenced string with no `rich.markup.escape` and
no `markup=False` on the widget crashes (or silently eats text from) the
whole render loop on an unmatched bracket.

Four sinks slipped past twenty correct ones when this was reviewed by eye
(`agent/tui/widgets/confirm.py`, three in `agent/tui/app.py`). This test
walks every resolvable `Static.update()` call site under `agent/tui/`
(production code only, not `tests/`) via the AST and asserts the argument
is either a plain string literal (no interpolation, nothing to escape), a
call that resolves to `rich.markup.escape`, or targets a widget declared
with `markup=False`.

Not exhaustive by construction (it can only resolve the two call shapes
below), but it is cheap and it is exactly the shape of check that would
have caught every C2 sink -- cheaper than relying on the next reviewer's
eye.
"""
from __future__ import annotations

import ast
from pathlib import Path

TUI_ROOT = Path(__file__).resolve().parents[1]  # agent/tui/


def _iter_source_files():
    for path in TUI_ROOT.rglob("*.py"):
        if "tests" in path.relative_to(TUI_ROOT).parts:
            continue
        yield path


def _collect_markup_false_ids(tree: ast.AST) -> set[str]:
    """Every widget id constructed as `Static(..., id="x", markup=False)`
    (any order of keywords)."""
    ids: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)
        if name != "Static":
            continue
        kw = {k.arg: k.value for k in node.keywords if k.arg}
        markup_val = kw.get("markup")
        id_val = kw.get("id")
        if (
            isinstance(markup_val, ast.Constant) and markup_val.value is False
            and isinstance(id_val, ast.Constant) and isinstance(id_val.value, str)
        ):
            ids.add(id_val.value)
    return ids


def _is_query_one_static(call: ast.Call) -> str | None:
    """If `call` is `<...>.query_one("#id", Static)`, return "id"."""
    func = call.func
    if not (isinstance(func, ast.Attribute) and func.attr == "query_one"):
        return None
    if len(call.args) < 2:
        return None
    id_arg, cls_arg = call.args[0], call.args[1]
    cls_name = cls_arg.id if isinstance(cls_arg, ast.Name) else None
    if cls_name != "Static":
        return None
    if isinstance(id_arg, ast.Constant) and isinstance(id_arg.value, str):
        return id_arg.value.lstrip("#")
    return None


def _is_escape_call(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    fname = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)
    return fname == "_escape_markup" or fname == "escape"


# Identifier names that, by convention in this codebase, carry remote- or
# model-influenced prose (an exception reason, a chat/model summary, a raw
# event, an evidence file's text, ...). An f-string interpolating any of
# these is a real sink and must be escaped like the five C2 sinks were;
# an f-string that interpolates only internally-computed values (e.g. a
# row count) is not.
_RISKY_NAMES = {
    "reason", "message", "text", "summary", "detail", "exc", "result",
    "ev", "event", "action", "chain", "path", "ref", "error", "problem",
    "problems_text", "answer",
}


def _names_in(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _arg_is_safe(node: ast.AST, fn: ast.AST | None = None, _seen: frozenset[str] = frozenset()) -> bool:
    # A conditional expression ("x if cond else y") is safe iff BOTH
    # branches are.
    if isinstance(node, ast.IfExp):
        return _arg_is_safe(node.body, fn, _seen) and _arg_is_safe(node.orelse, fn, _seen)
    # Plain string literal: nothing dynamic, nothing to escape.
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return True
    # Escaped at the call site.
    if _is_escape_call(node):
        return True
    # `<widget>.markup_text`: a small, named set of widgets (Roster) build
    # REAL Rich markup on purpose (color per status) and document that
    # choice (see widgets/roster.py); it is internally constructed, not
    # remote/model text, so it is intentionally exempt from escaping.
    if isinstance(node, ast.Attribute) and node.attr == "markup_text":
        return True
    # String concatenation ("a" + b, or text += "..."): safe iff both
    # sides are safe.
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _arg_is_safe(node.left, fn, _seen) and _arg_is_safe(node.right, fn, _seen)
    # An f-string is safe only if none of its interpolated expressions
    # reference a known risky name (see _RISKY_NAMES above).
    if isinstance(node, ast.JoinedStr):
        for value in node.values:
            if isinstance(value, ast.FormattedValue) and _names_in(value.value) & _RISKY_NAMES:
                return False
        return True
    # A local variable: safe iff EVERY assignment/augmented-assignment to
    # it in the same function has a safe right-hand side. Guarded against
    # infinite recursion (a name appearing more than once in its own
    # assignment chain) by `_seen`.
    if isinstance(node, ast.Name) and fn is not None and node.id not in _seen:
        assigns = [
            n.value for n in ast.walk(fn)
            if isinstance(n, (ast.Assign, ast.AugAssign))
            and (
                (isinstance(n, ast.Assign) and len(n.targets) == 1
                 and isinstance(n.targets[0], ast.Name) and n.targets[0].id == node.id)
                or (isinstance(n, ast.AugAssign)
                    and isinstance(n.target, ast.Name) and n.target.id == node.id)
            )
        ]
        if assigns:
            return all(_arg_is_safe(v, fn, _seen | {node.id}) for v in assigns)
    return False


def _resolve_var_to_static_id(fn: ast.FunctionDef, varname: str) -> str | None:
    """Best-effort: find `varname = <...>.query_one("#id", Static)` (or a
    chained attribute access off it) earlier in the same function body."""
    for node in ast.walk(fn):
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            tgt = node.targets[0]
            if isinstance(tgt, ast.Name) and tgt.id == varname and isinstance(node.value, ast.Call):
                found = _is_query_one_static(node.value)
                if found:
                    return found
    return None


def _check_file(path: Path, markup_false_ids: set[str]) -> list[str]:
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(path))
    problems: list[str] = []

    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for node in ast.walk(fn):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "update"):
                continue
            owner = node.func.value
            widget_id: str | None = None
            if isinstance(owner, ast.Call):
                widget_id = _is_query_one_static(owner)
            elif isinstance(owner, ast.Name):
                widget_id = _resolve_var_to_static_id(fn, owner.id)
            if widget_id is None:
                continue  # not a resolvable Static.update() call site
            if widget_id in markup_false_ids:
                continue  # safe by widget construction
            if not node.args:
                continue  # update() with only kwargs/no args -- not a text sink
            if not _arg_is_safe(node.args[0], fn):
                problems.append(
                    f"{path.relative_to(TUI_ROOT)}:{node.lineno}: "
                    f'Static("#{widget_id}").update(...) argument is neither a '
                    f"literal string nor escaped, and the widget is not markup=False"
                )
    return problems


def test_every_static_update_call_is_escaped_or_markup_disabled():
    paths = list(_iter_source_files())
    # Collected globally: a widget's `markup=False` constructor can live in
    # a different module (e.g. widgets/chrome.py) than the `.update()` call
    # site that relies on it (e.g. app.py).
    markup_false_ids: set[str] = set()
    for path in paths:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        markup_false_ids |= _collect_markup_false_ids(tree)

    problems: list[str] = []
    for path in paths:
        problems.extend(_check_file(path, markup_false_ids))
    assert problems == [], "\n".join(problems)
