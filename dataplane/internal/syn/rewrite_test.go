package syn

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

var windows = Profile{Window: 64240, Layout: []uint8{2, 1, 3, 1, 1, 4}}
var ios = Profile{Window: 65535, Timestamps: true, Layout: []uint8{2, 1, 3, 1, 1, 8, 4}}

func packet(v6 bool) []byte {
	const ipv4 = "4500003c0010400040060000c0000201c0000202"
	const ipv6 = "600000000028064020010db800000000000000000000000120010db8000000000000000000000002"
	const tcp = "5ba001bb00bc614e00000000a0c2fd2000000000020405a00402080a123456780000000001030307"
	header := ipv4
	if v6 {
		header = ipv6
	}
	p, err := hex.DecodeString(header + tcp)
	if err != nil {
		panic(err)
	}
	return p
}

func validChecksum(data []byte) bool {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(data[i])<<8 | uint32(data[i+1])
	}
	return sum%65535 == 0
}

func TestWindowsAndIOS(t *testing.T) {
	for _, tc := range []struct {
		name    string
		v6      bool
		profile Profile
		options string
	}{
		{"ipv4 windows", false, windows, "020405a00103030701010402"},
		{"ipv6 windows", true, windows, "020405a00103030701010402"},
		{"ipv4 ios", false, ios, "020405a0010303070101080a123456780000000004020000"},
		{"ipv6 ios", true, ios, "020405a0010303070101080a123456780000000004020000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := packet(tc.v6)
			if !tc.profile.Timestamps {
				original[len(original)-27] = 2
			}
			var scratch [BufferSize]byte
			p := Rewrite(&scratch, original, tc.profile)
			if p == nil {
				t.Fatal("packet was dropped")
			}
			offset := 20
			var pseudo []byte
			if tc.v6 {
				offset = 40
				if binary.BigEndian.Uint16(p[4:6]) != uint16(len(p)-offset) || !bytes.Equal(original[8:40], p[8:40]) {
					t.Fatal("IPv6 addresses or header length changed unexpectedly")
				}
				pseudo = append(pseudo, p[8:40]...)
				pseudo = binary.BigEndian.AppendUint32(pseudo, uint32(len(p)-offset))
				pseudo = append(pseudo, 0, 0, 0, 6)
			} else {
				if binary.BigEndian.Uint16(p[2:4]) != uint16(len(p)) || !validChecksum(p[:offset]) {
					t.Fatal("invalid IPv4 header")
				}
				pseudo = append(pseudo, p[12:20]...)
				pseudo = append(pseudo, 0, 6, 0, byte(len(p)-offset))
			}
			tcp := p[offset:]
			if !validChecksum(append(pseudo, tcp...)) {
				t.Fatal("invalid TCP checksum")
			}
			if hex.EncodeToString(tcp[20:]) != tc.options || tcp[13] != original[offset+13] || !bytes.Equal(tcp[:12], original[offset:offset+12]) {
				t.Fatalf("unexpected TCP SYN: %x", tcp)
			}
			if got := binary.BigEndian.Uint16(tcp[14:16]); got != tc.profile.Window {
				t.Fatalf("window=%d", got)
			}
		})
	}
}

func TestRejectsUnsupportedSYN(t *testing.T) {
	var dst [BufferSize]byte
	for _, tc := range []struct {
		v6     bool
		offset int
		value  byte
	}{
		{false, 6, 0x20}, {false, 33, 0x12}, {false, 40, 0xff}, {true, 6, 0}, {true, 53, 0x12}, {true, 5, 41},
	} {
		p := packet(tc.v6)
		p[tc.offset] = tc.value
		if Rewrite(&dst, p, windows) != nil {
			t.Fatalf("accepted malformed SYN at byte %d", tc.offset)
		}
	}
}

func BenchmarkRewriteIPv6(b *testing.B) {
	p := packet(true)
	var dst [BufferSize]byte
	b.ReportAllocs()
	for b.Loop() {
		if Rewrite(&dst, p, windows) == nil {
			b.Fatal("packet was dropped")
		}
	}
}
