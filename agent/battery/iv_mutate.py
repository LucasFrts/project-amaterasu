"""Deterministic body mutation for improper-input-validation (IIV) battery
templates (spec 2026-11-15-iiv-lead-gen-design, Adjudication item C).

`agent/corpus.py`'s privacy invariant never stores a captured body VALUE --
only `body_shape`, a flat/dotted field-name -> type-NAME map
(`type(v).__name__`: str/int/float/bool/list/dict/NoneType). This module
rebuilds two bodies from that shape alone:

- a plausible-VALID body -- every field filled with a non-degenerate,
  type-appropriate placeholder (never a real captured value);
- its one-field INVALID mutation -- the two bodies differ in exactly the
  field (or added sibling key) the template targets, never in any other
  field, so the `invalid-accepted` oracle's baseline/primary contrast is
  never muddied by an unrelated placeholder difference.

Pure; no network, no `send_fn`. `loader.py` uses `pick_target_field` alone
(as a bind-gate: can this template even apply to this endpoint's observed
body?); `executor.to_scenarios` calls `apply` to get both bodies.
"""
from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Any

# Plausible-valid filler per observed type NAME, used when no field-NAME
# hint applies (see `_filler_for`). Deliberately non-degenerate (1, not 0;
# "x", not "") -- the field a template mutates must be the ONLY field whose
# value changes between the valid baseline and the invalid primary; a
# degenerate filler (0/"") would make a "set this field to 0/''" mutation
# indistinguishable from the baseline itself.
_VALID_FILLER: dict[str, Any] = {
    "str": "x", "int": 1, "float": 1.0, "bool": True,
    "list": [], "dict": {}, "NoneType": None,
}

DEFAULT_OVERSIZE_LEN = 5000

# The mutation families Task 3 ships, one template each.
MUTATIONS = frozenset({"negative-zero", "empty-required", "oversize", "privileged-field"})

# Emission/ordering priority, highest-value family first (bug-hunter F1):
# privileged-field (mass-assignment/role escalation) and negative-zero
# (business-rule bypass) are the proven high-impact probes; oversize needs a
# genuine free-text field; empty-required is the cheapest/lowest-value.
FAMILY_PRIORITY = ("privileged-field", "negative-zero", "oversize", "empty-required")


def family_rank(mutation: str) -> int:
    """Sort rank of a mutation family (unknown sorts last)."""
    try:
        return FAMILY_PRIORITY.index(mutation)
    except ValueError:
        return len(FAMILY_PRIORITY)

# Field-name-leaf hints (lowercased) that mark a string field as
# identity-like (bug-hunter F2/F7): a generic "x" filler is BOTH (a) likely
# to fail a real email/url format check (making the VALID baseline itself
# 4xx -- a dead filler that silently zeroes yield) and (b) a UNIQUE-
# constrained column on a real app (two separate creates with the same
# "x" email collide and the second one is rejected before the IIV oracle
# ever sees it). `_filler_for` below gives each of these a format-correct,
# per-call-nonce value instead.
_EMAIL_LEAF_HINTS = ("email", "mail")
_URL_LEAF_HINTS = ("url", "uri", "link", "href", "callback")
_IDENTITY_LEAF_HINTS = ("username", "login", "handle")


def _nonce() -> str:
    return secrets.token_hex(4)


def _leaf(dotted: str) -> str:
    return dotted.rsplit(".", 1)[-1]


def _looks_like_id_field(leaf: str) -> bool:
    """True for `id`, `productId`, `product_id` -- false for `paid`/`avoid`
    (bug-hunter F7): the check is anchored to a real word/case boundary
    (`_id`, a capital-I `Id`, or the bare leaf `id`), never a loose
    case-insensitive `endswith('id')`, which would also fire on any common
    English word that happens to end in those two letters."""
    return leaf == "id" or leaf.endswith("_id") or leaf.endswith("Id")


def _filler_for(dotted: str, type_name: str | None, nonce: str) -> Any:
    """A plausible, FORMAT-aware filler for one `body_shape` field.

    Bug-hunter F7: a field-name-hinted shape (email/url/username, a
    *id/*_id foreign key) gets a value that actually SATISFIES that
    shape's own format/FK validation, not a generic type-only placeholder
    -- the whole point of the VALID baseline write is that it succeeds, so
    a dead filler here (an "x" where a real email regex lives) silently
    zeros this feature's yield on a real app without ever showing up as a
    IIV finding OR a visible failure; see `baseline-not-2xx` in the oracle,
    which is exactly the reason this would otherwise surface as.

    `nonce` is fresh PER BODY (one `build_valid_body` call), never per
    field -- bug-hunter F2: `apply()` builds the valid baseline body and
    the invalid-primary's base body via two INDEPENDENT calls, and a
    static filler made both calls' identity-like fields (most commonly
    email) identical, so the second create collided on a real unique
    constraint and was rejected (`primary-rejected`) before the oracle
    ever got a chance to judge the actual IIV mutation. Varying a
    NON-target field this way is always safe: the oracle's structural
    proof keys ONLY on `spec.iv_field`/`iv_value`, never on any other
    field's value.
    """
    leaf = _leaf(dotted)
    low = leaf.lower()
    if type_name == "str":
        if any(h in low for h in _EMAIL_LEAF_HINTS):
            return f"iiv-{nonce}@example.com"
        if any(h in low for h in _URL_LEAF_HINTS):
            return f"http://example.com/{nonce}"
        if low in _IDENTITY_LEAF_HINTS or low.endswith("name"):
            return f"iiv-{nonce}"
        return _VALID_FILLER.get(type_name, "x")
    if type_name in ("int", "float") and _looks_like_id_field(leaf):
        # A plausible EXISTING id (never a type-correct-but-meaningless
        # placeholder) -- a fabricated foreign-key id that fails its own
        # FK check is the same dead-filler trap as an unvalidated email.
        return 1.0 if type_name == "float" else 1
    return _VALID_FILLER.get(type_name, "x")


def _set_dotted(body: dict, dotted: str, value: Any) -> None:
    parts = dotted.split(".")
    node = body
    for p in parts[:-1]:
        node = node.setdefault(p, {})
    node[parts[-1]] = value


def build_valid_body(body_shape: dict | None) -> dict:
    """Rebuild a nested, plausible-valid body from a flat/dotted
    `body_shape` -- every field a non-degenerate, format-aware placeholder
    (`_filler_for`), never a real captured value (`agent/corpus.py`'s
    `RequestRecord` never stores one in the first place). A fresh nonce is
    drawn per CALL (not per field) so two independent calls (the baseline
    body and the invalid-primary's base body) never collide on an
    identity-like unique field (bug-hunter F2)."""
    nonce = _nonce()
    body: dict = {}
    for dotted, type_name in (body_shape or {}).items():
        _set_dotted(body, dotted, _filler_for(dotted, type_name, nonce))
    return body


def _is_format_constrained_leaf(leaf: str) -> bool:
    """email/url/identity/id-looking leaf: overwriting it with 5000 chars
    can only trip a format/FK check -> a guaranteed 4xx, a wasted write
    (bug-hunter F4)."""
    low = leaf.lower()
    return (any(h in low for h in _EMAIL_LEAF_HINTS)
            or any(h in low for h in _URL_LEAF_HINTS)
            or low in _IDENTITY_LEAF_HINTS
            or _looks_like_id_field(leaf))


def pick_target_field(body_shape: dict | None, names: list[str] | None,
                      types: list[str] | None, *,
                      require_hint: bool = False) -> str | None:
    """The body_shape field a field-targeting mutation (negative-zero /
    empty-required / oversize) would mutate: a name-hint match among fields
    of an allowed type wins; else the first field of an allowed type, in
    `body_shape`'s own (insertion) order. None when no field qualifies --
    the caller (loader's bind-gate, or `apply` below) must then refuse to
    bind/mutate rather than invent a field that was never observed.

    `require_hint=True` (oversize): ONLY a name-hint match binds -- no
    first-field fallback, and email/url/identity/*_id leaves are excluded
    from the pool entirely (bug-hunter F4)."""
    if not body_shape:
        return None
    allowed = set(types) if types else None
    name_set = {n.lower() for n in (names or [])}
    candidates = [(k, v) for k, v in body_shape.items()
                  if (allowed is None or v in allowed)
                  and not (require_hint and _is_format_constrained_leaf(k.rsplit(".", 1)[-1]))]
    if not candidates:
        return None
    for k, _v in candidates:
        leaf = k.rsplit(".", 1)[-1].lower()
        if leaf in name_set:
            return k
    if require_hint:
        # No genuine free-text name hint matched: do NOT fall back to an
        # arbitrary string field (email/url/*_id would 4xx -> wasted write).
        return None
    return candidates[0][0]


@dataclass
class Mutation:
    valid_body: dict    # the plausible-valid baseline body (base_body)
    invalid_body: dict  # valid_body with the ONE invalid change applied (payload)
    field: str           # dotted field name mutated, or the new sibling key added
    value: Any            # the injected invalid value (typed, never stringified here)


def _negative_zero_value(type_name: str | None) -> Any:
    return -1.0 if type_name == "float" else -1


def _zero_value(type_name: str | None) -> Any:
    return 0.0 if type_name == "float" else 0


def apply(*, mutation: str, body_shape: dict | None,
          target_field_names: list[str] | None = None,
          target_field_types: list[str] | None = None,
          extra_field: dict | None = None,
          oversize_len: int = DEFAULT_OVERSIZE_LEN,
          zero_variant: bool = False) -> "Mutation | None":
    """Compute the (valid, invalid) body pair for one IIV template against
    one endpoint's observed `body_shape`. None when the mutation cannot
    bind here (no observed body at all, no compatible field, or a
    malformed `privileged-field` declaration) -- the caller must never
    fall back to a fabricated/empty body (review-focus: no observed body
    => no IIV probe).

    `zero_variant` (bug-hunter F4) selects `negative-zero`'s SECOND
    boundary value: the default (False) is the "below the valid range"
    value (-1/-1.0 -- Payback Time's negative amount/quantity); `True`
    is the "zero is itself invalid" value (0/0.0 -- Zero Stars needs
    `rating: 0` specifically, not merely a negative one). Ignored by every
    other mutation. `executor.to_scenarios` calls `apply` once per variant
    so both are actually sent, not just one guessed boundary.
    """
    if not body_shape:
        return None

    if mutation == "privileged-field":
        if not extra_field or not extra_field.get("name"):
            return None
        field = str(extra_field["name"])
        value = extra_field.get("value", True)
        valid = build_valid_body(body_shape)
        invalid = build_valid_body(body_shape)
        _set_dotted(invalid, field, value)
        return Mutation(valid_body=valid, invalid_body=invalid, field=field, value=value)

    if mutation not in MUTATIONS:
        return None

    target = pick_target_field(body_shape, target_field_names, target_field_types,
                               require_hint=(mutation == "oversize"))
    if target is None:
        return None
    field_type = body_shape.get(target)

    if mutation == "negative-zero":
        value: Any = _zero_value(field_type) if zero_variant else _negative_zero_value(field_type)
    elif mutation == "empty-required":
        value = ""
    elif mutation == "oversize":
        value = "A" * oversize_len
    else:  # unreachable (guarded by the MUTATIONS check above); fail-closed
        return None

    valid = build_valid_body(body_shape)
    invalid = build_valid_body(body_shape)
    _set_dotted(invalid, target, value)
    return Mutation(valid_body=valid, invalid_body=invalid, field=target, value=value)
