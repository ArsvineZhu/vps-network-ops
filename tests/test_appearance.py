"""SYN layouts and route metrics must reproduce each target stack."""

import struct

import pytest

from vps_ops.appearance import APPEARANCES, IOS, LINUX, MSS, WINDOWS, checksum, rewrite

OPT_MSS = bytes.fromhex("020405b4")
OPT_SACK = bytes.fromhex("0402")
OPT_TS = bytes.fromhex("080a1234567800000000")
OPT_WS = bytes.fromhex("030307")
NOP = b"\x01"
LINUX_OPTIONS = OPT_MSS + OPT_SACK + OPT_TS + NOP + OPT_WS


def syn(options: bytes, flags: int = 0x02) -> bytes:
    ip_header = bytes.fromhex("45000000001040004006000031166f0cc0000202")
    tcp_header = struct.pack("!HHIIBBHHH", 23456, 443, 12345678, 0, 0, flags, 64240, 0, 0)
    raw = bytearray(ip_header + tcp_header + options)
    struct.pack_into("!H", raw, 2, len(raw))
    raw[32] = (5 + len(options) // 4) << 4
    return bytes(raw)


def tcp_checksum_valid(packet: bytes) -> bool:
    pseudo = packet[12:20] + struct.pack("!BBH", 0, 6, len(packet) - 20)
    return checksum(packet[:20]) == 0 and checksum(pseudo + packet[20:]) == 0


def test_windows_layout_drops_timestamps() -> None:
    result = rewrite(syn(LINUX_OPTIONS), WINDOWS)
    assert result[40:] == OPT_MSS + NOP + OPT_WS + NOP + NOP + OPT_SACK
    assert result[20:32] == syn(LINUX_OPTIONS)[20:32]
    assert tcp_checksum_valid(result)


def test_ios_layout_ends_with_two_eol_and_keeps_ecn_flags() -> None:
    result = rewrite(syn(LINUX_OPTIONS, flags=0xC2), IOS)
    assert result[40:] == OPT_MSS + NOP + OPT_WS + NOP + NOP + OPT_TS + OPT_SACK + b"\0\0"
    assert result[33] == 0xC2
    assert struct.unpack_from("!H", result, 34)[0] == 0xFFFF
    assert tcp_checksum_valid(result)


@pytest.mark.parametrize("options", (b"\x22\x02\0\0", OPT_MSS + OPT_MSS, b"\x03\x04\0\0"))
def test_unexpected_options_are_rejected(options: bytes) -> None:
    with pytest.raises(ValueError):
        rewrite(syn(options.ljust(-(-len(options) // 4) * 4, b"\0")), WINDOWS)


def test_non_initial_segments_are_rejected() -> None:
    with pytest.raises(ValueError):
        rewrite(syn(LINUX_OPTIONS, flags=0x12), IOS)


@pytest.mark.parametrize("appearance", APPEARANCES.values(), ids=lambda item: item.name)
def test_route_metrics_select_the_target_window_and_scale(appearance) -> None:
    metrics = appearance.route_metrics()
    values = dict(zip(metrics[::2], metrics[1::2], strict=False))
    assert int(values["hoplimit"]) == appearance.ttl
    assert int(values["window"]).bit_length() - 1 - 15 == appearance.window_scale
    if appearance.syn_window < 0xFFFF:
        assert int(values["initrwnd"]) * MSS == appearance.syn_window
    else:
        assert "initrwnd" not in values
    assert ("ecn" in metrics) == appearance.ecn


def test_linux_keeps_the_kernel_layout() -> None:
    assert LINUX.layout == ()
    assert (LINUX.ttl, LINUX.syn_window, LINUX.window_scale) == (64, 64240, 7)
