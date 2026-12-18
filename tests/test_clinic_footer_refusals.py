"""The clinic footer's own refusals: what its validators and its reader turn away.

`tests/test_clinic_footer.py` drives the signed exchange; this file goes at the small checks under
it one by one, so each refusal is shown with the input that reaches it and each is paired with an
input that passes (a refusal test is worth little if the same check refuses everything). All data
is FAKE; nothing here contacts a server.
"""

import copy
import hashlib
import http.client
import json

import pytest

from carlos_patient_portal import clinic_footer
from carlos_patient_portal.clinic_footer import (
    MAX_FOOTER_LOGO_BYTES,
    ClinicFooterSnapshot,
    ClinicFooterUnavailableError,
    bounded_json,
    decode_base64url,
    encode_base64url,
    footer_revision,
)
from tests.footer_support import fake_footer
from tests.support import TEST_STAFF_ASSERTION_KEY_ID, TEST_STAFF_ASSERTION_PRIVATE_KEY
from tests.test_clinic_footer import provider, vector

PLAIN = "FAKE Clinic footer"


def link_with(code_point):
    """A footer link whose address ends in one character, given by its code point."""
    return f'<a href="https://clinic.example.test/{chr(code_point)}">link</a>'


def snapshot_of(html, plain=PLAIN, clinic_id="clinic-a"):
    return ClinicFooterSnapshot(clinic_id, html, plain, footer_revision(html, plain, None))


# decode_base64url -------------------------------------------------------------------------------


def test_base64url_decodes_what_it_encodes():
    assert decode_base64url(encode_base64url(b"\x00\x00\x00"), maximum=3) == b"\x00\x00\x00"
    assert decode_base64url("AA", maximum=1) == b"\x00"


@pytest.mark.parametrize(
    "value,maximum",
    [
        (123, 3),  # not text
        ("", 3),  # nothing to decode
        ("ab+/", 3),  # the standard alphabet, not the URL-safe one
        ("AA AA", 3),  # a space
        ("AAAAA", 3),  # longer than the longest encoding of three bytes
        ("A", 3),  # one character is not a whole group even when padded
        ("AB", 3),  # decodes to one byte whose encoding is "AA": not the canonical form
        ("AAAA", 1),  # three bytes where one is the most allowed
    ],
    ids=[
        "not-text",
        "empty",
        "standard-alphabet",
        "space",
        "too-long",
        "bad-length",
        "non-canonical",
        "decoded-too-long",
    ],
)
def test_base64url_refuses_what_is_not_the_canonical_short_encoding(value, maximum):
    with pytest.raises(ClinicFooterUnavailableError) as refused:
        decode_base64url(value, maximum=maximum)
    assert refused.value.reason == "content"


# bounded_json -----------------------------------------------------------------------------------


def test_bounded_json_reads_an_object_within_its_limit():
    assert bounded_json(b'{"a":1}', maximum=7) == {"a": 1}


@pytest.mark.parametrize(
    "raw,maximum",
    [
        (b'{"a":1}', 6),  # one byte over the limit
        (b"[]", 10),  # valid JSON, but not an object
        (b'"text"', 10),
        (b'{"a":1,"a":2}', 20),  # the same name twice
        (b"\xff\xfe", 10),  # not UTF-8
        (b"{", 10),  # not JSON
    ],
    ids=["too-long", "array", "string", "duplicate-name", "not-utf8", "truncated"],
)
def test_bounded_json_refuses_anything_but_one_short_object(raw, maximum):
    with pytest.raises(ClinicFooterUnavailableError):
        bounded_json(raw, maximum=maximum)


# The footer's own text and HTML -----------------------------------------------------------------


def test_snapshot_takes_a_plain_footer_with_links_and_self_closing_tags():
    assert snapshot_of('<b>FAKE</b> <a href="https://clinic.example.test/hours">hours</a>').plain
    assert snapshot_of("<p/>FAKE footer").plain
    assert snapshot_of("<b>FAKE<br/>footer</b>").plain


@pytest.mark.parametrize(
    "html",
    [
        None,  # not text
        "\ud800<b>x</b>",  # a lone surrogate cannot be written out
        "<b>FAKE</b></b>",  # an end tag with nothing open
        "<b>FAKE</i>",  # an end tag that closes another tag
        "<!-- FAKE -->footer",
        "<!DOCTYPE html>footer",
        "<?php FAKE ?>footer",
        link_with(0x200B),  # a format character (zero-width space) in the link
        link_with(0xFFFD),  # a replacement character in the link
        '<a href="http://clinic.example.test/">link</a>',  # not https
        '<a href="https://clinic.example.test/" title="x">link</a>',  # a second attribute
        "<script>FAKE</script>",
        "<b>   </b>",  # nothing a reader would see
    ],
    ids=[
        "not-text",
        "lone-surrogate",
        "stray-end-tag",
        "crossed-end-tag",
        "comment",
        "doctype",
        "processing-instruction",
        "format-char-in-link",
        "replacement-char-in-link",
        "http-link",
        "second-attribute",
        "script",
        "nothing-visible",
    ],
)
def test_snapshot_refuses_html_outside_the_footer_policy(html):
    plain = PLAIN
    # The revision is the footer's own, whatever its characters, so that only the policy under test
    # can refuse it; a text that cannot be written out at all has no revision to compute.
    try:
        revision = footer_revision(html, plain, None)
    except (AttributeError, UnicodeError):
        revision = "0" * 64
    with pytest.raises(ClinicFooterUnavailableError) as refused:
        ClinicFooterSnapshot("clinic-a", html, plain, revision)
    assert refused.value.reason == "content"


def test_a_link_whose_address_has_only_plain_characters_is_taken_as_the_control():
    # The same shape as the refused link cases, with an ordinary last character: the revision is
    # computed the same way, so the refusals above are about the character, not the revision.
    assert snapshot_of(link_with(ord("x"))).html == link_with(ord("x"))


@pytest.mark.parametrize("clinic_id", ["", "clinic a", "clinic/a", "a" * 65, None, 7])
def test_snapshot_refuses_a_clinic_id_that_is_not_one_path_segment(clinic_id):
    with pytest.raises(ClinicFooterUnavailableError):
        snapshot_of("<b>FAKE</b>", clinic_id=clinic_id)
    assert snapshot_of("<b>FAKE</b>", clinic_id="clinic-a.b_c").clinic_id == "clinic-a.b_c"


def test_snapshot_refuses_a_parser_that_gives_up(monkeypatch):
    # The HTML parser's own failure, whatever its cause, is a refusal with the fixed reason and no
    # trace of the footer.
    def gives_up(self, data):
        raise ValueError("FAKE parser failure with footer text")

    monkeypatch.setattr(clinic_footer._FooterHtmlValidator, "feed", gives_up)
    with pytest.raises(ClinicFooterUnavailableError) as refused:
        snapshot_of("<b>FAKE</b>")
    assert refused.value.reason == "content"
    assert "FAKE parser" not in str(refused.value)
    assert refused.value.__cause__ is None


# from_dict --------------------------------------------------------------------------------------


def good_dict():
    return fake_footer(clinic_id="clinic-a").to_dict()


def test_a_snapshot_survives_its_own_dict():
    original = fake_footer(clinic_id="clinic-a")
    assert ClinicFooterSnapshot.from_dict(original.to_dict()) == original


def with_logo(**changes):
    value = good_dict()
    value["logo"] = {**value["logo"], **changes}
    return value


def without(key):
    value = good_dict()
    del value[key]
    return value


@pytest.mark.parametrize(
    "value",
    [
        without("revision"),
        {**good_dict(), "extra": 1},
        {**good_dict(), "logo": "FAKE"},
        {**good_dict(), "logo": {"content_id": "x"}},
        with_logo(bytes_base64=12345),
        with_logo(bytes_base64="A" * (4 * ((MAX_FOOTER_LOGO_BYTES + 2) // 3) + 4)),
        with_logo(bytes_base64="!!!!"),
        # Decodes to b"A" with that digest, so only its form can refuse it ("QQ==" is canonical).
        with_logo(bytes_base64="QR==", sha256=hashlib.sha256(b"A").hexdigest()),
        with_logo(sha256="0" * 64),
        with_logo(content_type="image/gif"),
    ],
    ids=[
        "missing-field",
        "extra-field",
        "logo-not-an-object",
        "logo-missing-fields",
        "logo-bytes-not-text",
        "logo-bytes-too-long",
        "logo-bytes-not-base64",
        "logo-bytes-non-canonical",
        "logo-digest-wrong",
        "logo-type-not-allowed",
    ],
)
def test_from_dict_refuses_a_snapshot_that_is_not_exactly_what_to_dict_gives(value):
    with pytest.raises(ClinicFooterUnavailableError):
        ClinicFooterSnapshot.from_dict(copy.deepcopy(value))


# The reader's own checks ------------------------------------------------------------------------


def test_the_deadline_socket_only_reads_binary():
    class NeverRead:
        def makefile(self, mode, buffering=-1):
            raise AssertionError("a text-mode reader must be refused before the socket is touched")

    reader = clinic_footer._DeadlineSocket(NeverRead(), deadline=1.0)
    with pytest.raises(ValueError, match="binary mode"):
        reader.makefile("r")


class FakeHttpsConnection:
    """An HTTPS connection whose response carries a header block and then body chunks."""

    def __init__(self, chunks, on_read=None):
        self.sock = None
        self.response = FakeResponse(chunks, on_read)
        self.closed = False

    def connect(self):
        pass

    def request(self, *args, **kwargs):
        pass

    def getresponse(self):
        return self.response

    def close(self):
        self.closed = True


class FakeResponse:
    status = 200

    def __init__(self, chunks, on_read):
        self.chunks = list(chunks)
        self.on_read = on_read
        self.closed = False

    def getheader(self, name, default=None):
        return {"Content-Type": "application/json"}.get(name, default)

    def read1(self, size):
        if self.on_read:
            self.on_read()
        return self.chunks.pop(0) if self.chunks else b""

    def close(self):
        self.closed = True


def reader_provider(monkeypatch, connection):
    client = provider(monkeypatch)
    monkeypatch.setattr(http.client, "HTTPSConnection", lambda *args, **kwargs: connection)
    return client


def test_the_body_is_read_while_time_remains(monkeypatch):
    connection = FakeHttpsConnection([b"{", b"}"])
    client = reader_provider(monkeypatch, connection)
    monkeypatch.setattr(clinic_footer.time, "monotonic", lambda: 0.0)
    assert client._fetch("nonce") == b"{}"
    assert connection.closed and connection.response.closed


def test_a_body_still_arriving_after_the_deadline_is_a_transport_failure(monkeypatch):
    clock = [0.0]
    connection = FakeHttpsConnection([b"{", b"}"], on_read=lambda: clock.__setitem__(0, 1000.0))
    client = reader_provider(monkeypatch, connection)
    monkeypatch.setattr(clinic_footer.time, "monotonic", lambda: clock[0])
    with pytest.raises(ClinicFooterUnavailableError) as late:
        client._fetch("nonce")
    assert late.value.reason == "transport"
    # Whatever happened, neither the response nor the connection is left open.
    assert connection.closed and connection.response.closed


# A signature that is the wrong size -------------------------------------------------------------
# The reader's own length check is an early exit with the reason the verifier gives for any bad
# signature, so this pins the reason and the accepted length; removing the check alone changes
# nothing a caller sees (a mutant without it passes, as the run for this file recorded).


def signed_with_signature_of(length):
    payload = copy.deepcopy(vector()["payload"])
    payload["kid"] = TEST_STAFF_ASSERTION_KEY_ID
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
    signature = TEST_STAFF_ASSERTION_PRIVATE_KEY.sign(raw)[:length]
    return json.dumps(
        {"assertion": encode_base64url(raw) + "." + encode_base64url(signature)}
    ).encode()


def test_a_whole_signature_is_accepted_and_one_byte_short_is_a_signature_failure(monkeypatch):
    client = provider(monkeypatch)
    monkeypatch.setattr(client, "_fetch", lambda nonce: signed_with_signature_of(64))
    assert client.snapshot().clinic_id == "clinic-a"
    monkeypatch.setattr(client, "_fetch", lambda nonce: signed_with_signature_of(63))
    with pytest.raises(ClinicFooterUnavailableError) as refused:
        client.snapshot()
    assert refused.value.reason == "signature"
