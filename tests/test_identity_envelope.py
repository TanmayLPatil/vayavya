"""Identity capture unwraps common API envelopes."""

from __future__ import annotations

from vayavya.capabilities.identity import extract_identity


def test_profile_wrapped_in_data_is_captured():
    identity = extract_identity(
        {"status": "success", "data": {"username": "a", "email": "a@lab.test",
                                       "admin": False}},
        label="a",
    )
    assert identity.email == "a@lab.test"
    assert identity.usable


def test_top_level_profile_still_works():
    identity = extract_identity({"id": 7, "email": "b@lab.test"}, label="b")
    assert identity.user_id == "7"
    assert identity.email == "b@lab.test"
