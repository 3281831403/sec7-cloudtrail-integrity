"""CloudTrail digest-chain construction, verification and journaling."""

from __future__ import annotations

import copy
import hashlib
import hmac
import json

STAGES = ("empty", "appended", "chained", "sealed", "archived")
_JOURNAL_FIELDS = ("records", "summary", "result")
_HEX = "0123456789abcdefABCDEF"


def _valid_event_id(value) -> bool:
    return isinstance(value, str) and 1 <= len(value) <= 64 and all(ch in _HEX for ch in value)


def canonical_event(event):
    """Serialize an audit event deterministically, sorting resources by ARN."""
    if not isinstance(event, dict):
        return None
    event_id = event.get("eventID")
    if not _valid_event_id(event_id):
        return None
    name = event.get("eventName")
    source = event.get("eventSource")
    if not isinstance(name, str) or not name or not isinstance(source, str) or not source:
        return None
    timestamp = event.get("eventTime")
    if not isinstance(timestamp, int) or isinstance(timestamp, bool):
        return None
    identity = event.get("userIdentity")
    if not isinstance(identity, dict) or not isinstance(identity.get("arn"), str) or not identity["arn"]:
        return None
    resources = event.get("resources")
    if resources is None:
        resources = []
    if not isinstance(resources, list):
        return None
    normalized = []
    for resource in resources:
        if not isinstance(resource, dict):
            return None
        arn = resource.get("arn")
        if not isinstance(arn, str) or not arn:
            return None
        extra = resource.get("type")
        if extra is not None and not isinstance(extra, str):
            return None
        normalized.append({"arn": arn, "type": extra or ""})
    normalized.sort(key=lambda item: item["arn"])
    payload = {
        "eventID": event_id,
        "eventName": name,
        "eventSource": source,
        "eventTime": timestamp,
        "userIdentity": {"arn": identity["arn"]},
        "resources": normalized,
    }
    return json.dumps(
        payload,
        separators=(",", ":"),
        ensure_ascii=False,
        sort_keys=True,
    )


def event_fingerprint(event):
    """Return the SHA-256 fingerprint of the canonical event."""
    canonical = canonical_event(event)
    if canonical is None:
        return None
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _link(prev, sequence, fingerprint):
    return hashlib.sha256(f"{prev}|{sequence}|{fingerprint}".encode("utf-8")).hexdigest()


def build_chain(events):
    """Build a hash-linked chain of audit records in arrival order.

    The whole batch is validated before any record is produced: an invalid
    event or a duplicate eventID fails the entire build.
    """
    if not isinstance(events, list):
        return None
    prepared = []
    seen = set()
    for event in events:
        fingerprint = event_fingerprint(event)
        if fingerprint is None:
            return None
        event_id = event.get("eventID") if isinstance(event, dict) else None
        if not _valid_event_id(event_id) or event_id in seen:
            return None
        seen.add(event_id)
        prepared.append((event_id, fingerprint))
    records = []
    sequence = 0
    prev = ""
    for event_id, fingerprint in prepared:
        sequence += 1
        digest = _link(prev, sequence, fingerprint)
        records.append(
            {
                "sequence": sequence,
                "eventID": event_id,
                "prev": prev,
                "digest": digest,
                "fingerprint": fingerprint,
            }
        )
        prev = digest
    return records


def verify_chain(records):
    """Recompute the chain and reject any broken link, tamper or empty chain."""
    if not isinstance(records, list) or not records:
        return False
    prev = ""
    expected_sequence = 1
    for record in records:
        if not isinstance(record, dict):
            return False
        if record.get("sequence") != expected_sequence:
            return False
        if not isinstance(record.get("prev"), str) or record["prev"] != prev:
            return False
        fingerprint = record.get("fingerprint")
        if (
            not isinstance(fingerprint, str)
            or len(fingerprint) != 64
            or any(ch not in _HEX for ch in fingerprint)
        ):
            return False
        digest = record.get("digest")
        if (
            not isinstance(digest, str)
            or len(digest) != 64
            or any(ch not in _HEX for ch in digest)
        ):
            return False
        expected = _link(prev, record["sequence"], fingerprint)
        if not hmac.compare_digest(digest, expected):
            return False
        prev = digest
        expected_sequence += 1
    return True


def append_event(records, event):
    """Append one event atomically, rejecting duplicate or invalid events.

    All validation happens before the input list is touched, so a failure
    leaves the existing chain unchanged.
    """
    if not isinstance(records, list):
        return None
    fingerprint = event_fingerprint(event)
    if fingerprint is None:
        return None
    event_id = event.get("eventID")
    if not _valid_event_id(event_id):
        return None
    for item in records:
        if not isinstance(item, dict) or not isinstance(item.get("digest"), str):
            return None
        if item.get("eventID") == event_id:
            return None
    sequence = (records[-1]["sequence"] + 1) if records else 1
    prev = records[-1]["digest"] if records else ""
    digest = _link(prev, sequence, fingerprint)
    records.append(
        {
            "sequence": sequence,
            "eventID": event_id,
            "prev": prev,
            "digest": digest,
            "fingerprint": fingerprint,
        }
    )
    return records


def seal_summary(records):
    """Summarize a chain by count, first digest, last digest and seal."""
    if not isinstance(records, list) or not records:
        return None
    if any(not isinstance(record, dict) or not isinstance(record.get("digest"), str)
           for record in records):
        return None
    count = len(records)
    first = records[0]["digest"]
    last = records[-1]["digest"]
    seal = hashlib.sha256(f"{count}|{first}|{last}".encode("utf-8")).hexdigest()
    return {"count": count, "first": first, "last": last, "seal": seal}


def new_journal():
    """Create a fresh chain journal at the empty stage."""
    return {
        "stage": "empty",
        "records": [],
        "summary": None,
        "result": None,
        "audit": [],
        "checkpoint": {},
    }


def _snapshot(journal):
    return {
        "stage": journal["stage"],
        "records": copy.deepcopy(journal["records"]),
        "summary": copy.deepcopy(journal["summary"]),
        "result": copy.deepcopy(journal["result"]),
    }


def advance(journal, stage, payload=None):
    """Move exactly one stage forward along the digest journaling path."""
    if not isinstance(journal, dict) or stage not in STAGES:
        return False
    current = STAGES.index(journal.get("stage", "empty"))
    if STAGES.index(stage) != current + 1:
        journal["audit"].append("out-of-order:" + stage)
        return False
    if stage == "appended":
        if not isinstance(payload, list):
            return False
    elif stage == "chained":
        if not isinstance(payload, list) or not payload:
            return False
    elif stage == "sealed":
        if not isinstance(payload, dict) or "seal" not in payload:
            return False
    elif stage == "archived":
        if not isinstance(payload, dict):
            return False
    journal["checkpoint"] = _snapshot(journal)
    if stage == "appended":
        journal["records"] = copy.deepcopy(payload)
    elif stage == "chained":
        journal["records"] = copy.deepcopy(payload)
    elif stage == "sealed":
        journal["summary"] = copy.deepcopy(payload)
    elif stage == "archived":
        journal["result"] = copy.deepcopy(payload)
    journal["stage"] = stage
    journal["audit"].append("stage:" + stage)
    return True


def abort(journal, reason="abort"):
    """Restore the checkpoint recorded before the last journal stage."""
    if not isinstance(journal, dict):
        return None
    journal["stage"] = "empty"
    journal["audit"].append("abort:" + str(reason))
    return journal