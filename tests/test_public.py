"""Public smoke tests for the audit digest chain."""

from __future__ import annotations

import copy

from ctintegrity import (
    append_event,
    build_chain,
    canonical_event,
    verify_chain,
)


def _event(event_id="a1b2c3d4", resources=("arn:aws:s3:::b", "arn:aws:s3:::a")):
    return {
        "eventID": event_id,
        "eventName": "AssumeRole",
        "eventSource": "sts.amazonaws.com",
        "eventTime": 1700000000,
        "userIdentity": {"arn": "arn:aws:iam::1:role/x"},
        "resources": [{"arn": arn, "type": "AWS::S3::Object"} for arn in resources],
    }


def test_public_canonical_form_ignores_key_and_resource_order() -> None:
    first = _event()
    second = _event(resources=("arn:aws:s3:::a", "arn:aws:s3:::b"))
    second = {key: second[key] for key in reversed(list(second))}
    assert canonical_event(first) == canonical_event(second)


def test_public_chain_sequences_start_at_one() -> None:
    chain = build_chain([_event("a1b2c3d4"), _event("b1b2c3d4")])
    assert [record["sequence"] for record in chain] == [1, 2]


def test_public_duplicate_event_ids_are_rejected() -> None:
    assert build_chain([_event("a1b2c3d4"), _event("a1b2c3d4")]) is None


def test_public_broken_previous_link_is_rejected() -> None:
    chain = build_chain([_event("a1b2c3d4"), _event("b1b2c3d4")])
    assert verify_chain(chain) is True
    tampered = copy.deepcopy(chain)
    tampered[1]["prev"] = "00" * 32
    assert verify_chain(tampered) is False


def test_public_append_failure_does_not_touch_the_input() -> None:
    chain = build_chain([_event("a1b2c3d4")])
    assert append_event(chain, _event("a1b2c3d4")) is None
    assert len(chain) == 1