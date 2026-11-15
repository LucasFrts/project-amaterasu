"""Unit tests for agent/battery/iv_mutate.py's bug-hunter fixes:
F2 (unique-key collision -- per-call nonce fillers), F4 (negative-zero must
also emit 0), F7 (format-aware fillers so the VALID baseline itself doesn't
4xx on a real app's own email/url/id validation)."""
from __future__ import annotations

from amaterasu.agent.battery import iv_mutate


def test_email_field_gets_a_format_correct_nonce_filler():
    body = iv_mutate.build_valid_body({"email": "str"})
    assert body["email"].count("@") == 1
    assert body["email"].endswith("@example.com")


def test_url_field_gets_a_format_correct_filler():
    body = iv_mutate.build_valid_body({"callbackUrl": "str"})
    assert body["callbackUrl"].startswith("http://")


def test_username_like_field_gets_a_non_degenerate_nonce_not_a_bare_x():
    body = iv_mutate.build_valid_body({"username": "str", "firstname": "str"})
    assert body["username"] != "x"
    assert body["firstname"] != "x"


def test_numeric_foreign_key_field_gets_a_plausible_existing_id():
    body = iv_mutate.build_valid_body({"productId": "int", "product_id": "int", "id": "int"})
    assert body["productId"] == 1
    assert body["product_id"] == 1
    assert body["id"] == 1


def test_word_ending_in_id_is_not_mistaken_for_an_id_field():
    # F7 anchoring: "paid"/"avoid" must not trigger the id-field filler --
    # only a real `id`/`*_id`/`*Id` boundary does.
    assert iv_mutate._looks_like_id_field("paid") is False
    assert iv_mutate._looks_like_id_field("avoid") is False
    assert iv_mutate._looks_like_id_field("id") is True
    assert iv_mutate._looks_like_id_field("product_id") is True
    assert iv_mutate._looks_like_id_field("productId") is True
    assert iv_mutate._looks_like_id_field("paidAmount") is False


def test_two_independent_calls_never_collide_on_an_identity_field():
    # F2: `apply()` builds the valid-baseline body and the invalid-primary's
    # base body via two INDEPENDENT `build_valid_body` calls -- each must
    # draw its own nonce, or the two creates collide on a real unique
    # constraint (most commonly email) and the second is rejected before
    # the IIV oracle ever gets a chance to judge the actual mutation.
    shape = {"email": "str", "rating": "int"}
    a = iv_mutate.build_valid_body(shape)
    b = iv_mutate.build_valid_body(shape)
    assert a["email"] != b["email"]


def test_negative_zero_default_is_the_below_range_value():
    mut = iv_mutate.apply(mutation="negative-zero", body_shape={"rating": "int"},
                          target_field_names=["rating"], target_field_types=["int", "float"])
    assert mut.value == -1


def test_negative_zero_zero_variant_is_the_zero_boundary_value():
    # F4: Zero Stars needs `rating: 0` specifically, not merely a negative
    # value -- the zero-is-itself-invalid boundary is a SEPARATE probe.
    mut = iv_mutate.apply(mutation="negative-zero", body_shape={"rating": "int"},
                          target_field_names=["rating"], target_field_types=["int", "float"],
                          zero_variant=True)
    assert mut.value == 0


def test_negative_zero_zero_variant_respects_float_type():
    mut = iv_mutate.apply(mutation="negative-zero", body_shape={"amount": "float"},
                          target_field_names=["amount"], target_field_types=["int", "float"],
                          zero_variant=True)
    assert mut.value == 0.0
    assert isinstance(mut.value, float)


def test_privileged_field_filler_untouched_by_zero_variant():
    # zero_variant is negative-zero-only -- it must not perturb an
    # unrelated mutation family.
    mut = iv_mutate.apply(mutation="privileged-field", body_shape={"email": "str"},
                          extra_field={"name": "isAdmin", "value": True}, zero_variant=True)
    assert mut.value is True
