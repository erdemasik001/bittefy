import pytest

from bittefy.chain.payload import (
    compact_prefix_len,
    fields_hash_text,
    fields_raw_bytes,
    has_variant,
    strip_compact_prefix,
    text_to_bytes,
)


@pytest.mark.parametrize("n", [0, 1, 63, 64, 90, 325, 16383, 16384, 70000])
def test_strip_compact_prefix_roundtrip(n):
    body = b"x" * n
    if n < 64:
        prefix = bytes([n << 2])
    elif n < 2**14:
        prefix = ((n << 2) | 1).to_bytes(2, "little")
    else:
        prefix = ((n << 2) | 2).to_bytes(4, "little")
    assert compact_prefix_len(prefix + body) == (len(prefix), n)
    assert strip_compact_prefix(prefix + body) == body


def test_strip_only_when_length_matches_exactly():
    # 't' = 0x74 -> mode 0, length 29; the body here is 3 bytes, so nothing is stripped
    assert strip_compact_prefix(b"t{}x") == b"t{}x"
    assert strip_compact_prefix(b"") == b""
    assert strip_compact_prefix(b"\x03abc") == b"\x03abc"  # mode 3 is never a prefix


def test_real_prefix_from_mainnet():
    # SN17 uid 105 on finney: 0x0169 >> 2 == 90 == len(body)
    body = b"{" + b"a" * 89
    assert strip_compact_prefix(b"\x69\x01" + body) == body


def test_text_to_bytes():
    assert text_to_bytes("0x6869") == b"hi"
    assert text_to_bytes("hello") == b"hello"
    assert text_to_bytes("0x729") == b"0x729"  # odd hex body stays text (SN41 payload)
    assert text_to_bytes("0xzz") == b"0xzz"
    assert text_to_bytes(b"\x01") == b"\x01"
    assert text_to_bytes([104, 105]) == b"hi"
    assert text_to_bytes("ü") == "ü".encode()
    with pytest.raises(TypeError):
        text_to_bytes(3.5)


def test_fields_helpers():
    fields = [{"Raw3": "0x616263"}, {"BigRaw": "0x6465"}, {"Sha256": "0x" + "00" * 32}, "None"]
    assert fields_raw_bytes(fields) == b"abcde"
    assert fields_hash_text(fields) == b"sha256:0x" + b"00" * 32
    assert has_variant(fields, "None")
    assert not has_variant(fields, "TimelockEncrypted")
