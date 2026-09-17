import hashlib

import pytest

from least_privilege_agent.contracts import WireError, canonical_bytes, digest
from least_privilege_agent.contracts.serialization import decode_json

pytestmark = pytest.mark.gate_case("P01-CANONICAL")


def test_canonical_golden_utf8_and_order():
    expected = b'{"a":[true,null,-2],"z":"caf\xc3\xa9"}'
    assert canonical_bytes({"z": "café", "a": [True, None, -2]}) == expected
    assert digest({"z": "café", "a": [True, None, -2]}) == hashlib.sha256(expected).hexdigest()
    assert digest({"a": [True, None, -2], "z": "café"}) == digest(decode_json(expected))
    assert digest({"a": [True, None, -2], "z": "cafe"}) != digest(decode_json(expected))


@pytest.mark.parametrize(
    "raw",
    [
        b'{"a":1,"a":2}',
        b'{"outer":{"a":1,"a":2}}',
        b'{"n":NaN}',
        b'{"n":Infinity}',
        b'{"n":1.0}',
        b'{"n":1e1}',
        b'{"n":9223372036854775808}',
        b'{"s":"\\ud800"}',
        b"\xff",
        b"{} trailing",
        b" " * 65537,
        b"[" * 34 + b"0" + b"]" * 34,
    ],
)
def test_decoder_rejects_ambiguous_numbers_keys_and_unbounded_payload(raw):
    with pytest.raises(WireError):
        decode_json(raw)


def test_no_unicode_normalization_or_string_trimming():
    assert digest("é") != digest("e\u0301")
    assert digest(" value ") != digest("value")


@pytest.mark.parametrize("value", [1.0, float("nan"), {1: "x"}, {"bad": "\ud800"}])
def test_encoder_rejects_noncanonical_types(value):
    with pytest.raises(WireError):
        canonical_bytes(value)
