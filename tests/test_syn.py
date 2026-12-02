"""Initial TCP SYN changes must preserve kernel-provided connection state."""

import struct

import pytest

from vps_ops.syn import SynProfile, rewrite

MSS = bytes.fromhex("020405b4")
SACK = bytes.fromhex("0402")
TIMESTAMP = bytes.fromhex("080a1234567800000000")
WS = bytes.fromhex("030307")
NOP = b"\x01"
PAYLOAD = b"odd"


def packet(options: bytes, payload: bytes = b"") -> bytes:
    ip_header = bytes.fromhex("452e00000010400040060000c0000201c0000202")
    tcp_header = struct.pack("!HHIIBBHHH", 23456, 443, 12345678, 0, 0, 0xC2, 30000, 0, 0)
    raw = bytearray(ip_header + tcp_header + options + payload)
    struct.pack_into("!H", raw, 2, len(raw))
    raw[32] = ((5 + len(options) // 4) << 4) | 1
    return bytes(raw)


def test_reorder_preserves_negotiated_values_and_syn_payload() -> None:
    source = packet(MSS + SACK + TIMESTAMP + NOP + WS, PAYLOAD)
    profile: SynProfile = {
        "options": ["mss", "nop", "ws", "nop", "nop", "sack", "timestamp"],
        "drop_timestamp": False,
        "syn_window": 35000,
    }
    result = rewrite(source, profile)
    assert result[20:32] == source[20:32]
    assert result[32:36] == b"\xb1\xc2\x75\x30"
    assert result[40:] == MSS + NOP + WS + NOP * 2 + SACK + TIMESTAMP + b"\0\0" + PAYLOAD
    assert struct.unpack_from("!H", result, 2)[0] == len(result)


def test_drop_timestamp_preserves_unrequested_option_layout() -> None:
    source = packet(MSS + SACK + TIMESTAMP + NOP + WS)
    result = rewrite(source, {"options": [], "drop_timestamp": True, "syn_window": 21000})
    assert result[40:] == MSS + SACK + NOP + WS + b"\0\0"
    assert struct.unpack_from("!H", result, 34)[0] == 21000


@pytest.mark.parametrize(
    "options",
    (
        b"\0\x01\0\0",
        b"\x22\x02\0\0",
        b"\x03\x03\x0f\0",
        MSS + MSS,
    ),
)
def test_invalid_or_unsupported_options_are_rejected(options: bytes) -> None:
    with pytest.raises(ValueError):
        rewrite(packet(options), {"options": ["mss"], "drop_timestamp": False, "syn_window": None})
