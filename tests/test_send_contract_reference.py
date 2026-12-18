# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 CARLOS Contributors. All Rights Reserved.
#
# This program is free software: you can redistribute it and/or modify it under the terms of the
# GNU Affero General Public License as published by the Free Software Foundation, either version 3
# of the License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without
# even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
# Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License along with this program.
# If not, see <https://www.gnu.org/licenses/>.


"""The `mycarlos-send/1` contract draft: the fixture is reproducible and matches the document.

The reference validators in the generator are the contract in code (the portal's own upload
request code is tested in test_mycarlos_send_requests.py); these tests re-run them over the
fixture's lists, pin EXACTLY which cases are accepted, and check the one end-to-end vector and the
properties the document claims.
"""

import hashlib
import importlib.util
import itertools
import json
import re
from pathlib import Path

HERE = Path(__file__).parent
FIXTURE_PATH = HERE / "fixtures/send-contract-v1.json"
DOC = (HERE.parent / "docs/architecture/mycarlos-send.md").read_text(encoding="utf-8")

_spec = importlib.util.spec_from_file_location(
    "send_contract_reference", HERE / "send_contract_reference.py"
)
reference = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(reference)
FIXTURE = json.loads(FIXTURE_PATH.read_bytes())


def accepted(cases):
    return {case["name"] for case in cases if case["expect"] == "accept"}


def test_the_fixture_is_exactly_what_the_generator_makes():
    made = json.dumps(reference.build(), indent=2, ensure_ascii=False).encode("utf-8") + b"\n"
    assert FIXTURE_PATH.read_bytes() == made


def test_every_listed_case_gives_its_expected_answer_from_the_reference_validators():
    for item in FIXTURE["outer_cases"]:
        result = reference.check_outer(item["object"], now=item["now"], anytime=item["anytime"])
        assert (result or "accept") == item["expect"], item["name"]
    for item in FIXTURE["envelope_cases"]:
        working = reference.PHASES[item["phase"]]
        result = reference.check_envelope(item["object"], working, item["anytime"])
        assert (result or "accept") == item["expect"], item["name"]
    for item in FIXTURE["request_cases"]:
        result = reference.check_request(item["object"], item["now"])
        assert (result or "accept") == item["expect"], item["name"]
    outer = FIXTURE["end_to_end"]["outer"]
    for item in FIXTURE["admission_cases"]:
        value = {**outer, "request_ref": item["request_ref"]}
        gone = (value["message_id"],) if item["message_cancelled"] else ()
        result = reference.portal_admit(
            value,
            item["row"],
            item["now"],
            requested=item["requested"],
            anytime=item["anytime"],
            cancelled_messages=gone,
        )
        assert result == item["expect"], item["name"]
    for item in FIXTURE["ack_cases"]:
        assert (reference.check_ack(item["object"]) or "accept") == item["expect"], item["name"]
    for item in FIXTURE["recall_cases"]:
        assert (reference.check_recall(item["object"]) or "accept") == item["expect"], item["name"]
    for item in FIXTURE["inbox_key_cases"]:
        result = reference.check_inbox_key(item["object"], item["now"], known=item["known"])
        assert (result or "accept") == item["expect"], item["name"]
    for item in FIXTURE["recall_binding_cases"]:
        outer = FIXTURE["end_to_end"]["outer"]
        result = reference.check_recall_binding(item["recall"], outer)
        assert (result or "accept") == item["expect"], item["name"]
    for item in FIXTURE["time_cases"]:
        result = reference.check_times(item["created_at"], item["expires_at"], item["now"])
        assert (result or "accept") == item["expect"], item["name"]
    for item in FIXTURE["text_cases"]:
        result = reference.check_text(item["text"], name=item["as_name"])
        assert (result or "accept") == item["expect"], item["name"]
    for item in FIXTURE["compact_cases"]:
        _value, reason = reference.check_compact_payload(item["payload_b64url"])
        assert (reason or "accept") == item["expect"], item["name"]


def test_exactly_these_cases_are_accepted_and_every_other_is_refused_with_a_reason():
    # No allowance for "a few more": the accepted set is pinned by name.
    assert accepted(FIXTURE["outer_cases"]) == {
        "exactly as built",
        "with a clock inside its lifetime",
        "created_at ahead of the clock within the skew",
        "no request_ref while the any-time switch is on",
    }
    assert accepted(FIXTURE["envelope_cases"]) == {
        "exactly as built",
        "a line feed in the body is allowed",
        "text and no attachment",
        "video in phase 2",
        "no request_ref while the any-time switch is on",
    }
    assert accepted(FIXTURE["request_cases"]) == {
        "as built",
        "a line feed in the words is allowed",
        "words of exactly 512 bytes",
        "a window of exactly 30 days",
    }
    assert accepted(FIXTURE["ack_cases"]) == {
        "collected",
        "filed",
        "refused with a reason",
        "refused: key revoked",
        "recalled",
        "recall refused with a reason",
        "refused: the scanner found something",
        "refused: the scanner stayed down until the message expired",
    }
    assert accepted(FIXTURE["recall_cases"]) == {"as built"}
    assert accepted(FIXTURE["inbox_key_cases"]) == {
        "an active statement inside its validity",
        "valid for exactly 30 days",
        "the serial the app already holds",
        "a higher serial",
        "a new key at a higher serial after a revocation",
    }
    # A revoked kid is never trusted again, and one serial names one key.
    inbox = {case["name"]: case["expect"] for case in FIXTURE["inbox_key_cases"]}
    assert inbox["a revoked key named active again at a higher serial"] == "revoked_wins"
    assert inbox["a key revoked long ago, named active at a much higher serial"] == "revoked_wins"
    assert inbox["the serial the app already holds, naming another key"] == "serial_reused"
    assert accepted(FIXTURE["recall_binding_cases"]) == {"as built"}
    assert accepted(FIXTURE["pair_cases"]) == {"as built"}
    assert accepted(FIXTURE["compact_cases"]) == {
        "the canonical payload",
        "the largest safe integer 2^53-1",
    }
    for key in (
        "outer_cases",
        "envelope_cases",
        "request_cases",
        "ack_cases",
        "recall_cases",
        "inbox_key_cases",
        "recall_binding_cases",
        "pair_cases",
        "compact_cases",
        "time_cases",
        "text_cases",
    ):
        for case in FIXTURE[key]:
            assert case["expect"] == "accept" or re.fullmatch(r"[a-z0-9_]+", case["expect"]), case


def test_the_version_is_exactly_the_integer_one_everywhere():
    for key in ("outer_cases", "envelope_cases"):
        by_name = {case["name"]: case for case in FIXTURE[key]}
        for label in ("2", "as text", "true", "1.0", "null"):
            assert by_name[f"version {label}"]["expect"] == "unsupported_version", (key, label)
    for key in ("ack_cases", "recall_cases", "request_cases"):
        for case in FIXTURE[key]:
            if case["name"].startswith("version"):
                assert case["expect"] == "unsupported_version"
    for bad in (True, 1.0, "1", None, 2):
        assert reference.version_ok({"v": bad}) is False
    assert reference.version_ok({"v": 1}) is True
    assert reference.version_ok({}) is False


def test_the_end_to_end_message_agrees_with_itself():
    end = FIXTURE["end_to_end"]
    outer, envelope = end["outer"], end["envelope"]
    chain = FIXTURE["chain"]
    assert end["pair_check"] == "accept"
    assert reference.check_outer(outer) is None
    assert reference.check_envelope(envelope) is None
    assert reference.check_pair(outer, envelope) is None
    hashes = {
        reference.ATTACHMENT_A: chain["attachment_a_chunk_sha256"],
        reference.ATTACHMENT_B: chain["attachment_b_chunk_sha256"],
    }
    sizes = {
        reference.ATTACHMENT_A: chain["attachment_a_chunk_sealed_sizes"],
        reference.ATTACHMENT_B: chain["attachment_b_chunk_sealed_sizes"],
    }
    heads = []
    for visible, described in zip(outer["attachments"], envelope["attachments"], strict=True):
        attachment_id = described["attachment_id"]
        chunk_hashes = [bytes.fromhex(h) for h in hashes[attachment_id]]
        recomputed = reference.head_from_hashes(
            envelope["message_id"], attachment_id, chunk_hashes
        ).hex()
        # The portal's recomputation, the signed envelope's head and the outer record all agree.
        assert visible["chain_head"] == recomputed == described["chain_head"]
        assert visible["chunk_count"] == len(chunk_hashes) == described["chunk_count"]
        assert (
            visible["size"] == sum(sizes[attachment_id]) == reference.sealed_size(described["size"])
        )
        assert described["chunk_count"] == -(-described["size"] // described["chunk_size"])
        heads.append(bytes.fromhex(recomputed))
    envelope_ciphertext_size = chain["envelope_ciphertext"]["size"]
    assert outer["envelope_size"] == envelope_ciphertext_size
    # The sealed plaintext is the ASCII compact signed form, not the bare canonical JSON.
    sealed = FIXTURE["envelope"]["sealed_plaintext"]
    assert outer["envelope_size"] == sealed["size"] + 16
    payload, signature = sealed["ascii"].split(".")
    assert payload == reference.b64u(reference.canonical(envelope))
    assert len(reference.base64.urlsafe_b64decode(signature + "==")) == 64
    assert sealed["size"] == len(sealed["ascii"]) and sealed["ascii"].isascii()
    assert outer["envelope_size"] >= FIXTURE["envelope"]["min_sealed_size"]
    assert outer["total_size"] == outer["envelope_size"] + sum(
        i["size"] for i in outer["attachments"]
    )
    assert outer["chunk_total"] == sum(i["chunk_count"] for i in outer["attachments"])
    message = hashlib.sha256(
        reference.frame(
            b"mycarlos-send/1 message",
            reference.uuid_bytes(outer["message_id"]),
            bytes.fromhex(outer["envelope_sha256"]),
            *heads,
        )
    ).hexdigest()
    assert message == outer["chain_head"] == chain["base"]["message_head"]
    # The plaintext hashes in the signed envelope are those of the plaintext it stands for.
    assert envelope["attachments"][0]["sha256"] == end["plaintext"]["plaintext_a_sha256"]
    assert envelope["attachments"][1]["sha256"] == end["plaintext"]["plaintext_b_sha256"]
    assert (
        FIXTURE["envelope"]["canonical"]["sha256"]
        == hashlib.sha256(reference.canonical(envelope)).hexdigest()
    )
    assert (
        FIXTURE["outer"]["canonical"]["sha256"]
        == hashlib.sha256(reference.canonical(outer)).hexdigest()
    )


def test_the_chain_binds_order_count_content_message_attachment_and_envelope():
    cases = {case["name"]: case for case in FIXTURE["chain"]["cases"]}
    base = FIXTURE["chain"]["base"]
    assert cases["the base chain"]["head"] == base["attachment_a_head"]
    for name, case in cases.items():
        if name == "the base chain":
            continue
        reference_head = (
            base["message_head"] if "message head" in name else base["attachment_a_head"]
        )
        assert case["head"] != reference_head, name
    heads = [case["head"] for case in cases.values()]
    assert len(set(heads)) == len(heads)


def test_a_signature_covers_a_domain_and_the_canonical_bytes_never_the_payload_alone():
    kinds = {
        "envelope": FIXTURE["envelope"],
        "ack": FIXTURE["acks"]["collected"],
        "recall": FIXTURE["recall"],
        "inbox_key": FIXTURE["inbox_key"],
        "request": FIXTURE["request"],
    }
    inputs = set()
    for kind, item in kinds.items():
        payload = bytes.fromhex(item["canonical"]["hex"])
        expected = reference.signing_input(kind, payload)
        assert bytes.fromhex(item["signing_input"]["hex"]) == expected
        assert expected != payload
        assert expected.startswith((len(reference.SIGN_DOMAINS[kind])).to_bytes(8, "big"))
        inputs.add(expected)
    assert len(inputs) == 5
    # The same payload under two domains gives two different inputs: no cross-purpose replay.
    same = b"{}"
    assert len({reference.signing_input(kind, same) for kind in reference.SIGN_DOMAINS}) == 5
    assert FIXTURE["compact_form"].count("canonical(parse(payload)) == payload") == 1


def test_no_delivery_state_says_read_and_the_machine_is_closed():
    states = FIXTURE["states"]
    assert not {"read", "seen", "reviewed", "delivered_to_clinician"} & set(states)
    for state, meaning in states.items():
        assert meaning["never_means"] and meaning["by"], state
    transitions = FIXTURE["transitions"]
    known = set(states)
    for source, targets in transitions.items():
        assert source in known and set(targets) <= known
    for final in ("refused", "expired", "recalled", "cancelled"):
        assert transitions[final] == []
    # "filed" is reachable only from "collected", "collected" only from "received", and the portal's
    # own expiry cannot end a collected message.
    assert "filed" in transitions["collected"] and "filed" not in transitions["received"]
    assert "expired" not in transitions["collected"] and "expired" not in transitions["filed"]
    assert transitions["filed"] == ["recalled"]
    # Who makes each claim true: the clinic's states are signed, the portal's are labelled.
    assert states["collected"]["by"] == states["filed"]["by"] == "clinic-signed"
    assert states["received"]["by"] == "portal-claim"
    for rule in ("after_a_signed_collected", "cancel_vs_complete", "recall_vs_accept", "recall"):
        assert FIXTURE["rules"][rule]
    assert "NEW message_id" in FIXTURE["rules"]["interrupted_send"]


def test_the_acknowledgement_states_and_reasons_are_the_documented_ones():
    for name in ("refusal_reasons", "recall_refusal_reasons"):
        reasons = FIXTURE[name]
        assert len(reasons) == len(set(reasons))
        for reason in reasons:
            assert f"`{reason}`" in DOC, reason
    assert FIXTURE["ack_states"] == ["collected", "filed", "refused", "recalled", "recall_refused"]
    for state in FIXTURE["ack_states"]:
        assert f"`{state}`" in DOC, state


def test_the_document_carries_the_limits_and_the_defaults_the_fixture_has():
    limits = FIXTURE["limits"]
    assert limits["body_max_bytes"] == 8192 and "8,192" in DOC
    assert limits["chunk_plain_max"] == 4 * 1024 * 1024 and "4 MiB" in DOC
    assert limits["attachments_max"] == 10 and "at most **10**" in DOC
    assert limits["chunks_per_attachment_max"] == 128 and "128 chunks" in DOC
    assert limits["lifetime_max_seconds"] == 7 * 24 * 3600 and "7 days" in DOC
    assert limits["sealed_key_bytes"] == 80 and "exactly 80" in DOC
    assert limits["envelope_sealed_max"] == 256 * 1024 and "256 KiB" in DOC
    assert limits["created_skew_seconds"] == 300 and "300 s" in DOC
    # Ten manifests at the manifest limit, as text, fit the envelope budget with the rest.
    manifest_text = -(-limits["manifest_max_bytes"] * 4 // 3)
    assert 10 * manifest_text + 40 * 1024 < limits["envelope_sealed_max"]
    for phase in ("phase1", "phase2_video"):
        assert phase in FIXTURE["phases"] and phase in DOC
    assert "## Defaults (approved with the contract, 14 Dec 2026)" in DOC
    for question in range(1, 15):
        assert f"| Q{question} |" in DOC, question


def test_every_route_in_the_fixture_is_in_the_document_and_no_route_parameter_has_a_slash():
    for method, path, _auth, _answers in FIXTURE["routes"]:
        assert f"`{method} {path.split('?')[0]}`" in DOC or path in DOC, (method, path)
        # `{a}/chunks/{n}` is three segments; no single parameter such as {part} holds a slash.
        assert "{part}" not in path
    statuses = {row[2] for row in FIXTURE["idempotency"]}
    assert {200, 201, 404, 409, 410, 422} <= statuses
    texts = " ".join(row[1] for row in FIXTURE["idempotency"])
    assert "tombstone" in texts and "300 s" in texts and "another device" in texts
    assert "(device, message_id, chain_head)" in " ".join(row[1] for row in FIXTURE["idempotency"])


def test_what_the_portal_learns_is_stated_and_the_aead_bytes_are_unique_per_place():
    assert FIXTURE["portal_learns"] and FIXTURE["portal_does_not_learn"]
    for line in ("size buckets", "Padding"):
        assert line in DOC
    aead = FIXTURE["aead"]
    names = ("envelope_nonce", "chunk_nonce_a0_n0", "chunk_nonce_a1_n2")
    assert len({aead[key]["hex"] for key in names}) == 3
    assert all(len(bytes.fromhex(aead[key]["hex"])) == 12 for key in names)


def test_the_worst_case_envelope_fits_the_budget_with_headroom_and_is_accepted():
    worst = FIXTURE["worst_case_envelope"]
    envelope, compact, sealed = reference.worst_case_envelope()
    assert worst["sealed_size"] == sealed == len(compact) + 16
    assert worst["check_envelope"] == "accept" == (reference.check_envelope(envelope) or "accept")
    assert sealed <= reference.LIMITS["envelope_sealed_max"]
    assert worst["headroom"] == reference.LIMITS["envelope_sealed_max"] - sealed
    assert 8 * 1024 <= worst["headroom"] <= 16 * 1024  # about 9 KB of headroom, pinned
    assert len(envelope["attachments"]) == 10


def test_canonical_bytes_are_i_json_and_the_text_unassigned_rule_is_stated():
    for bad in (1.0, float("nan"), 2**53, -1, True):
        assert reference.is_int(bad) is False
    assert reference.is_int(2**53 - 1) and reference.is_int(0)
    for line in ("RFC 8785", "Gson", "2^53-1", "lone surrogate", "Unicode 16.0"):
        assert line in DOC, line
    for step in FIXTURE["check_order"]:
        assert step
    assert [step[0] for step in FIXTURE["check_order"]] == ["1", "2", "3", "4", "5", "6"]
    # Only decoding comes before the signature; no JSON is parsed from unverified bytes.
    assert "signature" in FIXTURE["check_order"][1] and "JSON" in FIXTURE["check_order"][2]
    assert "Before verifying or hashing anything" not in DOC
    # Canonical base64url: one text per byte string.
    by_name = {case["name"]: case for case in FIXTURE["compact_cases"]}
    for name in (
        "non-zero unused bits in the last character",
        "a length that leaves one character over",
        "padded base64url",
    ):
        assert by_name[name]["expect"] == "not_base64url", name


def test_hostile_shapes_are_refused_by_name_and_never_raise():
    def expect(key):
        return {case["name"]: case["expect"] for case in FIXTURE[key]}

    compact = expect("compact_cases")
    for name in (
        "nesting nine deep",
        "nesting 900 deep (json.loads accepts it)",
        "nesting 5,000 deep (beyond the parser's own recursion)",
    ):
        assert compact[name] == "not_json", name
    assert FIXTURE["limits"]["json_depth_max"] == 8 and "nested more than 8 deep" in DOC
    # A boolean is never an integer, though Python compares True == 1.
    outer = expect("outer_cases")
    assert outer["an attachment index of true"] == "bad_number"
    assert outer["an attachment_count of true"] == "bad_number"
    assert expect("envelope_cases")["a chunk_count of true"] == "bad_chunk_count"
    conversation = "a conversation_id that is not the message_id (v1 has no replies)"
    assert expect("envelope_cases")[conversation] == "bad_conversation"
    # Every signed object's ceiling is enforced on its canonical bytes.
    over = {
        "outer_cases": "over the 16 KiB ceiling as a whole",
        "ack_cases": "over the 4 KiB ceiling as a whole",
        "recall_cases": "over the 1 KiB ceiling as a whole",
        "inbox_key_cases": "over the 2 KiB ceiling as a whole",
        "request_cases": "fields within their limits, over the 2 KiB ceiling as a whole",
    }
    for key, name in over.items():
        assert expect(key)[name] == "object_too_large", (key, name)
    assert "`object_too_large`" in DOC


# --- the request-only window (upload requests) ---------------------------------------------------


def admissions():
    return {case["name"]: case for case in FIXTURE["admission_cases"]}


def test_a_closed_window_gives_one_answer_that_says_nothing_about_the_request():
    cases = admissions()
    closed = [
        "no such request",
        "another account's request",
        "a request already used by another send",
        "a request reserved by another send",
        "a reservation idle for exactly an hour still holds",
        "a withdrawn request",
        "an open request past its time",
        "a request the patient declined",
        "an open request while the clinic's requested switch is off",
        "the same send retried while the requested switch is off, its reservation still held",
        "a live request named while only the any-time switch is on",
    ]
    for name in closed:
        assert cases[name]["expect"] == "not_found", name
    # One status and one body for all of them: nothing tells the cases apart.
    answer = FIXTURE["admission_answers"]["not_found"]
    assert answer == [404, {"code": "not_found"}]
    assert {tuple(map(str, FIXTURE["admission_answers"][cases[n]["expect"]])) for n in closed} == {
        tuple(map(str, answer))
    }
    # The two other refusals are for a live request of the device's own account, or for no request.
    assert (
        cases["a request that allows one file when the send has two"]["expect"] == "request_limit"
    )
    assert cases["no request_ref while the any-time switch is off"]["expect"] == "request_required"
    # max_bytes is plaintext: the files' own sizes, not their sealed sizes.
    plain = sum(item["size"] for item in FIXTURE["end_to_end"]["envelope"]["attachments"])
    exact = cases["files of exactly max_bytes in plaintext (their sealed size is larger)"]
    assert exact["row"]["max_bytes"] == plain and exact["expect"] == "created"
    over = cases["files one plaintext byte over max_bytes"]
    assert over["row"]["max_bytes"] == plain - 1 and over["expect"] == "request_limit"
    # A retried create writes nothing while its reservation holds, so it does not extend it.
    sequences = {case["name"]: case for case in FIXTURE["sequence_cases"]}
    idle = sequences["a retried create does not keep an idle reservation alive"]
    assert [t[1] for t in idle["trace"] if t[0] != "tick"][-1] == "window_lost"


def test_the_window_is_for_exactly_one_send_and_a_retry_is_not_a_second_window():
    cases = admissions()
    assert cases["an open request"]["expect"] == "created"
    assert cases["a request already used by this send, retried"]["expect"] == "same_record"
    assert cases["a request reserved by this send, retried"]["expect"] == "same_record"
    # A reservation holds the request against expiry, and lapses only when idle for over an hour.
    assert (
        cases["a request reserved by this send does not run out under the upload"]["expect"]
        == "same_record"
    )
    assert (
        cases["a reservation idle for more than an hour opens the request again"]["expect"]
        == "created"
    )
    assert reference.LIMITS["reservation_idle_seconds"] == 3600
    states, transitions = FIXTURE["request_states"], FIXTURE["request_transitions"]
    assert set(states) == set(transitions)
    for source, targets in transitions.items():
        assert set(targets) <= set(states), source
    for final in ("submitted", "withdrawn", "expired", "declined"):
        assert transitions[final] == [], final
    # Only an open request can be declined (a reserved one is cancelled by its app first).
    assert [s for s, t in transitions.items() if "declined" in t] == ["open"]
    # Only an open request can be reserved, only a reservation can be submitted, none reopens.
    assert [s for s, t in transitions.items() if "reserved" in t] == ["open"]
    assert [s for s, t in transitions.items() if "submitted" in t] == ["reserved"]
    assert "open" not in transitions["submitted"]
    for state, meaning in states.items():
        assert meaning["by"] and meaning["never_means"], state
    assert not {"read", "seen", "reviewed"} & set(states)


def test_two_clinic_switches_answering_requests_on_and_sending_any_time_off_by_default():
    caps = FIXTURE["capabilities"]
    # The capabilities are unsigned: they never carry safety text.
    assert "notice" not in caps["fields"]
    assert "no `notice` field" in DOC and "fixed text in myCarlos" in DOC
    # No request state reaches the device signed, so none is labelled as clinic-signed there.
    assert all(state["by"] != "clinic-signed" for state in FIXTURE["request_states"].values())
    assert caps["defaults"] == {"requested_send": True, "anytime_send": False}
    assert {"requested_send", "anytime_send"} <= set(caps["fields"])
    assert "unsolicited_send" not in caps["fields"]
    assert DOC.count("unsolicited_send") == 1  # only the revision note that retires it
    modules = FIXTURE["modules"]
    assert set(modules) == {"patient_send_requested", "patient_send_any_time"}
    assert modules["patient_send_requested"]["default"] is True
    assert modules["patient_send_any_time"]["default"] is False
    for key, module in modules.items():
        assert f"`{key}`" in DOC and module["capability"] in caps["fields"], key
        assert module["plain_words"] in DOC, key
    assert "off with no stored value" in DOC and "409 module_disabled" in DOC
    for key in ("outer_cases", "envelope_cases"):
        by_name = {case["name"]: case for case in FIXTURE[key]}
        off = by_name["no request_ref while the any-time switch is off"]
        assert off["expect"] == "request_required" and off["anytime"] is False
        on = by_name["no request_ref while the any-time switch is on"]
        assert on["expect"] == "accept" and on["anytime"] is True
    cases = admissions()
    assert cases["no request_ref while the any-time switch is on"]["expect"] == "created"
    # The switches are independent: any time on, requested off still admits a message without one.
    both = "no request_ref while the any-time switch is on and the requested switch off"
    assert cases[both]["expect"] == "created"
    outer = FIXTURE["end_to_end"]["outer"]
    envelope = FIXTURE["end_to_end"]["envelope"]
    assert outer["request_ref"] == envelope["request_ref"] == FIXTURE["identifiers"]["request_ref"]
    assert reference.OPAQUE_REF.match(outer["request_ref"])
    # A request_ref in the signed envelope that the outer record does not carry is a pair failure.
    by_name = {case["name"]: case for case in FIXTURE["pair_cases"]}
    other = "a request_ref in the signed envelope that the portal's outer record does not carry"
    assert by_name[other]["expect"] == "pair_request_ref"


def test_the_words_of_a_request_reach_the_patient_but_never_the_portal():
    request = FIXTURE["request"]
    for words in ("need", "why", "provider"):
        assert words in request["object"] and words not in request["portal_fields"], words
    assert "device" in request["sealed_to"] and "never reads the words" in request["sealed_to"]
    assert request["signed_by"].startswith("a clinic signing key")
    assert reference.check_request(request["object"]) is None
    assert any(
        "what an upload request asks for" in line for line in FIXTURE["portal_does_not_learn"]
    )
    payload = bytes.fromhex(request["canonical"]["hex"])
    assert payload == reference.canonical(request["object"])
    assert len(payload) <= reference.LIMITS["request_max_bytes"]
    assert bytes.fromhex(request["signing_input"]["hex"]) == reference.signing_input(
        "request", payload
    )


def test_the_document_names_the_request_window_its_job_key_its_permission_and_its_staff_right():
    for line in (
        "Upload requests: the clinic asks first",
        "`upload-sync`",
        "`portal.upload_request.collect`",
        "`portal.upload_request.manage`",
        "`_portal.upload_request`",
        "the request-only window",
        "two independent clinic switches",
        "requesting provider's inbox",
        "one answer, 404, with the",
        "`request_ref`",
    ):
        assert line in DOC, line
    # The latest decisions replaced the open scanner-location and gateway-preset proposals.
    for decision in (
        "**Where it runs (decided, Ben, 9 Dec 2026: on the CARLOS host).**",
        "**Gateway preset (decided, Ben, 10 Dec 2026):** requested **on**, any time **off**",
    ):
        assert decision in DOC, decision
    for decided in ("Q5", "Q13", "Q14", "Q15"):
        assert f"| {decided} |" in DOC and "Decided (Ben, 4 Dec 2026)" in DOC, decided
    for reason in (
        "no_such_request",
        "request_closed",
        "request_required",
        "request_limit_exceeded",
    ):
        assert f"`{reason}`" in DOC and reason in FIXTURE["refusal_reasons"], reason
    # The old job is gone: collecting is `upload-sync`, a separate key from the other jobs.
    assert "send-sync" not in DOC
    routes = {(method, path): auth for method, path, auth, _ in FIXTURE["routes"]}
    collect = [a for (m, p), a in routes.items() if p.startswith("/internal/carlos/mycarlos/sends")]
    assert collect and all("job upload-sync, portal.upload_request.collect" in a for a in collect)
    staff = [
        a
        for (m, p), a in routes.items()
        if "/upload-requests" in p and p.startswith("/internal/carlos/") and "/mycarlos/" not in p
    ]
    assert len(staff) == 3 and all("portal.upload_request.manage" in a for a in staff)
    # The job learns of requests closed without a send (declined, expired) with the collect key.
    closed = routes[("POST", "/internal/carlos/mycarlos/upload-requests/closed")]
    assert "job upload-sync, portal.upload_request.collect" in closed
    assert ("POST", "/api/mycarlos/upload-requests/{request_ref}/decline") in routes


def test_every_request_rule_is_pinned_in_the_fixture_and_the_document_agrees_with_it():
    for rule in (
        "request_single_use",
        "request_closed_answer",
        "request_required",
        "clinic_files_only_what_it_asked",
    ):
        assert FIXTURE["rules"][rule], rule
    assert (
        "says nothing about whether the request exists" in FIXTURE["rules"]["request_closed_answer"]
    )
    limits = FIXTURE["limits"]
    assert limits["request_lifetime_max_seconds"] == 30 * 24 * 3600 and "at most 30 days" in DOC
    assert limits["request_words_max_bytes"] == 512 and "1 to 512 bytes" in DOC
    assert limits["request_provider_max_chars"] == 120
    assert limits["reservation_idle_seconds"] == 3600 and "3600" in DOC
    # A request can ask for no more than a message can hold.
    assert reference.check_request(reference.request_object(max_files=11)) == "bad_limit"
    assert reference.check_request(reference.request_object(max_files=10)) is None


def test_complete_and_withdraw_follow_the_reference_and_a_lost_window_is_the_closed_answer():
    for case in FIXTURE["complete_cases"]:
        answer, _after = reference.portal_complete(case["row"], case["message_id"], case["now"])
        assert answer == case["expect"], case["name"]
    for case in FIXTURE["withdraw_cases"]:
        answer, _after = reference.portal_withdraw(case["row"], case["now"])
        assert answer == case["expect"], case["name"]
    for case in FIXTURE["decline_cases"]:
        answer, after = reference.portal_decline(
            case["row"], case["now"], requested=case["requested"]
        )
        assert answer == case["expect"], case["name"]
        assert (None if after is None else after["state"]) == case["request_state_after"], case[
            "name"
        ]
    answers = FIXTURE["admission_answers"]
    # A lost window on complete is the SAME answer and body as any closed window on create.
    assert answers["window_lost"] == answers["not_found"] == [404, {"code": "not_found"}]
    by_name = {case["name"]: case for case in FIXTURE["complete_cases"]}
    for name in (
        "the clinic withdrew the request during the upload",
        "the reservation lapsed and nobody took the window",
        "the reservation lapsed and another send took the window",
        "the window was submitted by another send",
    ):
        assert by_name[name]["expect"] == "window_lost", name
    assert by_name["the last part arrived exactly an hour ago"]["expect"] == "received"
    sequences = {case["name"]: case for case in FIXTURE["sequence_cases"]}
    wins = sequences["complete wins the lock, then the withdrawal"]
    assert [t[1] for t in wins["trace"]] == ["created", "received", "already_submitted"]
    assert wins["final_state"] == "submitted"
    loses = sequences["the withdrawal wins the lock, then complete"]
    assert [t[1] for t in loses["trace"]] == ["created", "withdrawn", "window_lost"]
    assert loses["final_state"] == "withdrawn"
    admissions_by_name = admissions()
    assert (
        admissions_by_name[
            "the same send retried after its reservation lapsed, the request still open"
        ]["expect"]
        == "same_record"
    )
    for name in (
        "the same send retried after another send took the window",
        "the same send retried after its reservation lapsed and the request ran out",
    ):
        assert admissions_by_name[name]["expect"] == "not_found", name
    # After a 404 at complete the message is cancelled, a tombstone: a create for it is 410, and the
    # app sends the next attempt as a NEW message_id.
    cancelled = (
        "a create retried for a message the portal cancelled after a lost window, request open"
    )
    assert admissions_by_name[cancelled]["expect"] == "gone"
    assert FIXTURE["admission_answers"]["gone"][0] == 410
    assert "starts a new `message_id`" in DOC and "right after the last part" in DOC


def test_there_are_never_two_completed_sends_for_one_window_in_any_order_of_events():
    steps = [
        ("create", reference.MESSAGE_ID),
        ("create", reference.OTHER_MESSAGE_ID),
        ("part", reference.MESSAGE_ID),
        ("part", reference.OTHER_MESSAGE_ID),
        ("complete", reference.MESSAGE_ID),
        ("complete", reference.OTHER_MESSAGE_ID),
        ("cancel", reference.MESSAGE_ID),
        ("withdraw",),
        ("decline",),
        ("tick", 3601),
    ]
    start = {
        "request_ref": reference.REQUEST_REF,
        "recipient_id": reference.RECIPIENT_ID,
        "created_at": reference.REQUEST_CREATED_AT,
        "expires_at": reference.REQUEST_EXPIRES_AT,
        "max_files": 3,
        "max_bytes": 40 * reference.MIB,
        "state": "open",
        "reserved_by": None,
        "reserved_at": None,
    }
    checked = 0
    for length in range(1, 6):
        for sequence in itertools.product(steps, repeat=length):
            row, clock = dict(start), reference.CREATED_AT + 60
            completed, withdrawn_before = set(), False
            for step in sequence:
                if step[0] == "tick":
                    clock += step[1]
                    continue
                answer, row = reference.portal_step(row, step, clock)
                if step[0] == "withdraw" and answer == "withdrawn":
                    withdrawn_before = True
                if step[0] == "decline" and answer == "declined":
                    # A window is declined only while nothing has completed against it.
                    assert not completed, sequence
                    withdrawn_before = True
                if step[0] == "complete" and answer == "received":
                    completed.add(step[1])
                    # A window the clinic withdrew, or the patient declined, first is never
                    # completed afterwards.
                    assert not withdrawn_before, sequence
                if step[0] == "cancel":
                    # A send that has completed is never cancelled: 409 use_recall, row unchanged.
                    assert (answer == "use_recall") == (step[1] in completed), sequence
            assert len(completed) <= 1, sequence
            if completed:
                assert row["state"] == "submitted" and row["reserved_by"] in completed, sequence
            checked += 1
    assert checked == sum(len(steps) ** n for n in range(1, 6))  # every order up to five events


def test_the_patient_may_decline_an_open_request_and_nothing_else():
    by_name = {case["name"]: case for case in FIXTURE["decline_cases"]}
    assert by_name["an open request"]["expect"] == "declined"
    assert by_name["an open request"]["request_state_after"] == "declined"
    assert by_name["a request already declined"]["expect"] == "declined_again"
    assert by_name["a request reserved by a send"]["expect"] == "send_in_progress"
    assert by_name["a request reserved by a send"]["request_state_after"] == "reserved"
    assert (
        by_name["a reservation idle for more than an hour (the request is open again)"]["expect"]
        == "declined"
    )
    for name in (
        "a request already submitted",
        "a withdrawn request",
        "a request that has run out",
        "another account's request",
        "no such request",
        "an open request while the requested switch is off",
    ):
        assert by_name[name]["expect"] == "not_found", name
    answers = FIXTURE["admission_answers"]
    # A closed request answers a decline exactly as it answers a create: one 404, one body.
    assert answers["not_found"] == [404, {"code": "not_found"}]
    assert answers["send_in_progress"] == [409, {"code": "send_in_progress"}]
    assert answers["declined"] == answers["declined_again"] == [200, {"state": "declined"}]
    # A staff withdrawal of a declined request has nothing to do and changes nothing.
    withdrawals = {case["name"]: case for case in FIXTURE["withdraw_cases"]}
    declined = withdrawals["a request the patient declined"]
    assert (
        declined["expect"] == "already_declined" and declined["request_state_after"] == "declined"
    )
    assert FIXTURE["rules"]["decline"] and "/decline" in DOC and "`send_in_progress`" in DOC
    assert "upload-requests/closed" in DOC


def test_the_virus_scan_is_required_and_only_clean_files_are_released():
    states, transitions = FIXTURE["scan_states"], FIXTURE["scan_transitions"]
    assert (
        set(states)
        == set(transitions)
        == {
            "pending_scan",
            "scanner_unavailable",
            "clean",
            "rejected",
        }
    )
    assert transitions["clean"] == transitions["rejected"] == []
    assert [s for s, t in transitions.items() if "clean" in t] == ["pending_scan"]
    for state in ("pending_scan", "scanner_unavailable"):
        assert states[state]["patient_sees"] == "collected", state
    assert "scan_failed" not in FIXTURE["refusal_reasons"]
    for reason in ("scan_rejected", "scan_unavailable"):
        assert reason in FIXTURE["refusal_reasons"] and f"`{reason}`" in DOC, reason
    assert "scan" in reference.ACK_FIELDS
    by_name = {case["name"]: case for case in FIXTURE["ack_cases"]}
    for name in (
        "filed without a scan",
        "collected claiming clean",
        "a scan_rejected refusal claiming clean",
        "a scan_unavailable refusal claiming rejected",
        "a scan of an unknown word",
    ):
        assert by_name[name]["expect"] == "scan_mismatch", name
    assert by_name["the retired reason scan_failed"]["expect"] == "bad_reason"
    assert (
        by_name["an acknowledgement without the scan field"]["expect"] == "unknown_or_missing_field"
    )
    assert "Required means fail closed" in DOC and "ClamAV" in DOC


def test_a_refused_answer_closes_the_request_on_both_sides():
    # The portal's request is submitted at complete and never reopens: a refused answer must not
    # leave CARLOS's request looking open to the requesting provider.
    # Only an AUTHENTICATED answer may close it: the portal holds every open request_ref, so a
    # refusal decided before the signature verified must never tell the provider anything.
    close = FIXTURE["refusals_that_close_the_request"]
    assert close == [
        "expired",
        "too_large",
        "type_not_allowed",
        "active_content",
        "scan_rejected",
        "scan_unavailable",
        "chain_mismatch",
        "hash_mismatch",
        "request_limit_exceeded",
    ]
    assert set(close) <= set(FIXTURE["refusal_reasons"])
    damage = FIXTURE["refusals_shown_as_transit_damage"]
    assert damage == ["chain_mismatch", "hash_mismatch"] and set(damage) <= set(close)
    for reason in FIXTURE["refusal_reasons"]:
        assert reference.refusal_closes_the_request(reason, authenticated=True) is (
            reason in close
        ), reason
        assert not reference.refusal_closes_the_request(reason, authenticated=False), reason
    # Decided before the signature verified, or about the clinic's own state: never closes.
    for reason in (
        "unsupported_version",
        "bad_signature",
        "device_not_accepted",
        "key_revoked",
        "clinic_mismatch",
        "owner_group_missing",
        "not_enabled",
        "no_such_request",
        "request_closed",
        "duplicate_message",
        "request_required",
    ):
        assert not reference.refusal_closes_the_request(reason, authenticated=True), reason
    by_situation = {row[1]: row[3] for row in FIXTURE["idempotency"] if row[0] == "CARLOS filing"}
    stays = by_situation[
        "a message naming an open request, refused bad_signature (before its signature verified)"
    ]
    assert "stays open" in stays and "shown nothing" in stays
    try:
        reference.refusal_closes_the_request("recall_too_late", authenticated=True)
    except ValueError:
        pass
    else:
        raise AssertionError("a recall refusal is not a refusal of a message")
    assert "answer_refused" in FIXTURE["rules"]["refused_answer_closes_request"]
    assert "A refused answer closes the request on both sides" in DOC
    assert "`answer_refused`" in DOC and "only for an\n   authenticated answer" in DOC
    assert "AUTHENTICATED" in FIXTURE["rules"]["refused_answer_closes_request"]
    # The scan's waiting rule no longer promises the patient may simply send again.
    assert "deletes the quarantine copy, and the patient may send again" not in DOC


def test_a_request_has_small_fixed_defaults_and_is_never_extended():
    limits = FIXTURE["limits"]
    assert limits["request_max_files_default"] == 3
    assert limits["request_lifetime_default_seconds"] == 7 * 24 * 3600
    assert limits["request_lifetime_default_seconds"] <= limits["request_lifetime_max_seconds"]
    assert FIXTURE["rules"]["no_extensions"] and "No extensions" in DOC


def test_canonical_orders_keys_by_utf16_code_unit_as_rfc_8785_does():
    # Characters by code point, so the source holds no escapes or invisible characters.
    euro, hebrew, smile, o_umlaut = chr(0x20AC), chr(0xFB33), chr(0x1F600), chr(0xF6)
    private, astral = chr(0xE000), chr(0x10000)
    # RFC 8785 section 3.2.3's own example: U+1F600 (D83D DE00) sorts before U+FB33 by UTF-16
    # code unit, though after it by code point.
    keys = [euro, chr(0x0D), hebrew, "1", smile, chr(0x80), o_umlaut]
    value = {key: index for index, key in enumerate(keys)}
    expected = [chr(0x0D), "1", chr(0x80), o_umlaut, euro, smile, hebrew]
    assert list(json.loads(reference.canonical(value))) == expected
    # The same rule in nested objects: U+10000 (D800 DC00) before U+E000.
    nested = {"b": {private: 2, astral: 1}, "a": [{private: None, astral: None}]}
    text = '{"a":[{"A":null,"P":null}],"b":{"A":1,"P":2}}'
    assert reference.canonical(nested) == text.replace("A", astral).replace("P", private).encode()
    # Code point order (json.dumps sort_keys) gets these wrong, so the test pins the fix.
    by_code_point = json.dumps(nested, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    assert by_code_point.encode() != reference.canonical(nested)


def reask(reason="scan_unavailable", **changes):
    pending = dict(
        previous_decision=None,
        authenticated=True,
        retries_issued=0,
        refused_at=100,
        now=100,
        original_expires_at=100 + 86400,
        requested_enabled=True,
        scanner_up=True,
        patient_open=0,
        provider_asked_again=False,
    )
    return reference.reask_decision(reason, **(pending | changes))


def test_only_authenticated_blameless_refusals_start_a_fresh_request():
    for reason in FIXTURE["refusal_reasons"]:
        if reason in ("chain_mismatch", "hash_mismatch", "scan_unavailable"):
            assert reask(reason) == "issue_fresh_request"
        else:
            assert reask(reason) == "no_retry"
        assert reask(reason, authenticated=False) == "no_retry"


def test_repeated_refusals_back_off_from_the_latest_refusal():
    for retries, hours in enumerate((1, 2, 4, 8, 8, 8), start=1):
        due = 100 + hours * 3600
        assert reask(retries_issued=retries, now=due - 1) == "wait_for_delay"
        assert reask(retries_issued=retries, now=due) == "issue_fresh_request"


def test_retry_obeys_requested_switch_and_the_patients_open_request_cap():
    assert reask(patient_open=3) == "wait_for_slot"
    assert reask(now=101, requested_enabled=False, patient_open=3) == "cancel"
    assert reask(retries_issued=1, requested_enabled=False) == "cancel"
    assert reask(retries_issued=1, now=3699, patient_open=2) == "wait_for_delay"
    assert reask(retries_issued=1, now=3700, patient_open=3) == "wait_for_slot"
    assert reask(retries_issued=1, now=3701, patient_open=2) == "issue_fresh_request"


def test_damage_on_the_way_stops_at_the_original_deadline_even_while_waiting():
    for reason in ("chain_mismatch", "hash_mismatch"):
        for now in (3700, 3701):
            for occupied in (dict(), dict(patient_open=3)):
                assert (
                    reask(reason, retries_issued=2, now=now, original_expires_at=3700, **occupied)
                    == "expire_and_notify_provider"
                )
            assert reask(reason, now=now, original_expires_at=3700) == "expire_and_notify_provider"


def test_a_scanner_outage_is_reasked_after_a_seven_day_message_with_a_default_request():
    # The default setup: a 7-day request, answered the next day with a message that may live 7
    # days. The scanner stays down, so the refusal arrives a day after the request ended.
    sent_at = reference.REQUEST_CREATED_AT + 86_400
    refused_at = sent_at + 7 * 86_400
    assert refused_at > reference.REQUEST_EXPIRES_AT
    late = dict(refused_at=refused_at, original_expires_at=reference.REQUEST_EXPIRES_AT)
    assert reask(now=refused_at, **late) == "issue_fresh_request"
    # Damage on the way keeps the original deadline: past it, the provider is told instead.
    assert reask("hash_mismatch", now=refused_at, **late) == "expire_and_notify_provider"


def test_a_scanner_outage_waits_for_the_scanner_inside_its_own_seven_days():
    week = reference.SCAN_UNAVAILABLE_RETRY_SECONDS
    assert week == 7 * 86_400
    expired_request = dict(original_expires_at=50)
    assert reask(scanner_up=False, **expired_request) == "wait_for_scanner"
    assert reask(now=100 + week - 1, scanner_up=False) == "wait_for_scanner"
    assert reask(now=100 + week - 1, **expired_request) == "issue_fresh_request"
    for scanner_up in (True, False):
        assert reask(now=100 + week, scanner_up=scanner_up) == "expire_and_notify_provider"
    # The scanner gate is for scanner outages only.
    assert reask("chain_mismatch", scanner_up=False) == "issue_fresh_request"
    waiting = reask(scanner_up=False)
    assert reask(previous_decision=waiting, now=101) == "issue_fresh_request"


def test_a_providers_own_new_request_replaces_the_pending_reask():
    for reason in ("chain_mismatch", "hash_mismatch", "scan_unavailable"):
        for waiting in (dict(), dict(patient_open=3), dict(scanner_up=False), dict(now=99999999)):
            assert reask(reason, provider_asked_again=True, **waiting) == "superseded"
        assert reask(reason, retries_issued=2, provider_asked_again=True) == "superseded"
    superseded = reask(provider_asked_again=True)
    # Later polls never re-ask, even once the provider's own request has closed.
    assert reask(previous_decision=superseded, now=3700) == "superseded"
    assert reask("expired", provider_asked_again=True) == "no_retry"


def test_a_refusal_arriving_while_requested_sending_is_off_is_not_reasked():
    for reason in ("chain_mismatch", "hash_mismatch", "scan_unavailable"):
        arrived = reask(reason, requested_enabled=False)
        assert arrived == "cancel"
        assert reask(reason, previous_decision=arrived, now=3700) == "cancelled"


def test_a_settled_retry_and_the_providers_screen_hold_on_every_later_poll():
    settled = {
        "reasked": (reask(), "retry_status"),
        "superseded": (reask(provider_asked_again=True), "own_new_request"),
        "cancelled": (reask(requested_enabled=False), "make_a_new_request"),
        "expired": (reask(now=100 + 7 * 86_400), "make_a_new_request"),
        "no_retry": (reask("too_large"), "make_a_new_request"),
    }
    for state, (first, screen) in settled.items():
        assert reference.reask_provider_sees(first) == screen
        decision = first
        # Polls later, with every input as favourable to a re-ask as it can be.
        for now in (101, 3700, 100 + 6 * 86_400, 100 + 30 * 86_400):
            decision = reask(previous_decision=decision, retries_issued=1, now=now)
            assert decision == state
            assert reference.reask_provider_sees(decision) == screen
    try:
        reask(previous_decision="retrying")
    except ValueError:
        pass
    else:
        raise AssertionError("an unknown carried decision must not be read as a new refusal")


def test_the_provider_sees_make_a_new_request_once_no_retry_is_coming():
    assert reference.reask_provider_sees(reask(requested_enabled=False)) == "make_a_new_request"
    assert reference.reask_provider_sees(reask(now=100 + 7 * 86_400)) == "make_a_new_request"
    assert reference.reask_provider_sees(reask("too_large")) == "make_a_new_request"
    assert reference.reask_provider_sees(reask(provider_asked_again=True)) == "own_new_request"
    for pending in (dict(retries_issued=1), dict(scanner_up=False), dict(patient_open=3), dict()):
        assert reference.reask_provider_sees(reask(**pending)) == "retry_status"
    try:
        reference.reask_provider_sees("retrying")
    except ValueError:
        pass
    else:
        raise AssertionError("an unknown decision must not map to a screen")


def test_switching_requested_sending_back_on_does_not_revive_a_cancelled_retry():
    waiting = reask(retries_issued=1)
    assert waiting == "wait_for_delay"
    cancelled = reask(previous_decision=waiting, retries_issued=1, now=101, requested_enabled=False)
    assert cancelled == "cancel"
    resumed = reask(previous_decision=cancelled, retries_issued=1, now=3700)
    assert resumed == "cancelled"
    assert reask(previous_decision=resumed, retries_issued=1, now=3701) == "cancelled"


# Frozen at approval (14 Dec 2026): a change to any signed or sealed object is mycarlos-send/2.
# `test_the_fixture_is_exactly_what_the_generator_makes` proves the file matches the generator,
# but a generator change would move both together; this pin makes the freeze enforceable. myCarlos
# (src-tauri/src/send_contract/fixture_tests.rs) and CARLOS
# (PortalMyCarlosSendContractFixtureUnitTest) pin the same SHA-256 of their byte-identical copies.
FROZEN_SHA256 = "931fea4110574fad981cb4a6b06c53af16f98341055c2e51c3f36b1d3c2ddb16"


def test_the_fixture_is_the_frozen_v1_bytes_the_other_repositories_pin():
    assert hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest() == FROZEN_SHA256


def test_identifiers_with_a_trailing_line_feed_are_refused():
    # The patterns end in `$`, which `re.match` lets match before a final line feed; the
    # reference uses `fullmatch`, so only the exact characters pass.
    assert reference.id_text(reference.CLINIC_ID)
    assert not reference.id_text(reference.CLINIC_ID + "\n")
    assert reference.uuid4(reference.MESSAGE_ID)
    assert not reference.uuid4(reference.MESSAGE_ID + "\n")
    now = reference.REQUEST_CREATED_AT + 60
    assert reference.check_request(reference.request_object(), now) is None
    trailing = reference.request_object(request_ref=reference.REQUEST_REF + "\n")
    assert reference.check_request(trailing, now) == "bad_ref"
