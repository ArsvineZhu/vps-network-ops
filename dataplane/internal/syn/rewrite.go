// Package syn rewrites the first TCP segment of marked proxy connections.
package syn

import "encoding/binary"

// BufferSize covers an IPv6 base header and a full TCP header.
const BufferSize = 100

type Profile struct {
	Mark       uint32  `json:"mark"`
	Window     uint16  `json:"window"`
	Timestamps bool    `json:"timestamps"`
	Layout     []uint8 `json:"layout"`
}

// Rewrite writes the new SYN into dst, or returns nil if the packet is unsupported.
// The kernel's MSS, sequence number and negotiated TCP flags are retained.
func Rewrite(dst *[BufferSize]byte, packet []byte, profile Profile) []byte {
	if len(packet) < 40 {
		return nil
	}
	ipHeader := 20
	ipv6 := packet[0]>>4 == 6
	if ipv6 {
		ipHeader = 40
		if len(packet) < 60 || packet[6] != 6 || int(binary.BigEndian.Uint16(packet[4:6])) != len(packet)-40 {
			return nil
		}
	} else if packet[0] != 0x45 || packet[9] != 6 || int(binary.BigEndian.Uint16(packet[2:4])) != len(packet) || binary.BigEndian.Uint16(packet[6:8])&0x3fff != 0 {
		return nil
	}
	tcp := packet[ipHeader:]
	if tcp[13]&0x3f != 2 || int(tcp[12]>>4)*4 != len(tcp) || len(tcp) > 60 {
		return nil
	}

	var options [9][]byte
	for rest := tcp[20:]; len(rest) != 0; {
		kind := rest[0]
		if kind == 0 {
			break
		}
		if kind == 1 {
			rest = rest[1:]
			continue
		}
		size := optionSize(kind)
		if size == 0 || len(rest) < size || int(rest[1]) != size || options[kind] != nil {
			return nil
		}
		options[kind] = rest[:size]
		rest = rest[size:]
	}
	if !profile.Timestamps {
		options[8] = nil
	}
	headerSize := ipHeader + 20
	copy(dst[:headerSize], packet[:headerSize])
	out := dst[:headerSize]
	for _, kind := range profile.Layout {
		if kind == 1 {
			out = append(out, 1)
		} else {
			out = append(out, options[kind]...)
			options[kind] = nil
		}
	}
	for _, option := range options {
		out = append(out, option...)
	}
	for len(out)%4 != 0 {
		out = append(out, 0)
	}
	out[ipHeader+12] = byte((len(out)-ipHeader)/4)<<4 | tcp[12]&15
	if profile.Window == 65535 || binary.BigEndian.Uint16(tcp[14:16]) > profile.Window {
		binary.BigEndian.PutUint16(out[ipHeader+14:], profile.Window)
	}
	binary.BigEndian.PutUint16(out[ipHeader+16:], 0)
	var addresses []byte
	if ipv6 {
		binary.BigEndian.PutUint16(out[4:], uint16(len(out)-40))
		addresses = out[8:40]
	} else {
		binary.BigEndian.PutUint16(out[2:], uint16(len(out)))
		binary.BigEndian.PutUint16(out[10:], 0)
		binary.BigEndian.PutUint16(out[10:], checksum(sum(out[:20])))
		addresses = out[12:20]
	}
	// Both pseudo headers have the same word sum: addresses + TCP length + protocol.
	value := sum(addresses) + uint32(len(out)-ipHeader) + 6 + sum(out[ipHeader:])
	binary.BigEndian.PutUint16(out[ipHeader+16:], checksum(value))
	return out
}

func optionSize(kind uint8) int {
	switch kind {
	case 2:
		return 4
	case 3:
		return 3
	case 4:
		return 2
	case 8:
		return 10
	default:
		return 0
	}
}

func sum(data []byte) uint32 {
	var value uint32
	for len(data) >= 2 {
		value += uint32(binary.BigEndian.Uint16(data))
		data = data[2:]
	}
	if len(data) == 1 {
		value += uint32(data[0]) << 8
	}
	return value
}

func checksum(value uint32) uint16 {
	for value > 0xffff {
		value = (value & 0xffff) + (value >> 16)
	}
	return ^uint16(value)
}
