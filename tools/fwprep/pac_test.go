// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

// Encodings from LLVM's assembler (llvm-mc -triple=aarch64 -mattr=+v8.4a,+pauth,+jsconv,+rcpc-immo).
var pacCases = []struct {
	asm  string
	in   uint32
	want uint32 // 0: left as it is
}{
	{"pacia x1, x2", 0xDAC10041, armNop},
	{"pacib x3, sp", 0xDAC107E3, armNop},
	{"pacda x4, x5", 0xDAC108A4, armNop},
	{"pacdb x6, x7", 0xDAC10CE6, armNop},
	{"autia x8, x9", 0xDAC11128, armNop},
	{"autib x30, sp", 0xDAC117FE, armNop},
	{"autda x10, x11", 0xDAC1196A, armNop},
	{"autdb x12, x13", 0xDAC11DAC, armNop},
	{"paciza x14", 0xDAC123EE, armNop},
	{"pacizb x15", 0xDAC127EF, armNop},
	{"pacdza x16", 0xDAC12BF0, armNop},
	{"pacdzb x17", 0xDAC12FF1, armNop},
	{"autiza x18", 0xDAC133F2, armNop},
	{"autizb x19", 0xDAC137F3, armNop},
	{"autdza x20", 0xDAC13BF4, armNop},
	{"autdzb x21", 0xDAC13FF5, armNop},
	{"paciza with Rn != 31 (unallocated)", 0xDAC1202E, 0},
	{"xpaci x22", 0xDAC143F6, armNop},
	{"xpacd x23", 0xDAC147F7, armNop},
	{"pacga x0, x1, x2 -> eor x0, x1, x2", 0x9AC23020, 0xCA020020},
	{"pacga x0, x1, sp", 0x9ADF3020, 0},
	{"braa x16, x17 -> br x16", 0xD71F0A11, 0xD61F0200},
	{"brab x1, sp -> br x1", 0xD71F0C3F, 0xD61F0020},
	{"braaz x16 -> br x16", 0xD61F0A1F, 0xD61F0200},
	{"brabz x2 -> br x2", 0xD61F0C5F, 0xD61F0040},
	{"blraa x8, x9 -> blr x8", 0xD73F0909, 0xD63F0100},
	{"blrab x10, x11 -> blr x10", 0xD73F0D4B, 0xD63F0140},
	{"blraaz x12 -> blr x12", 0xD63F099F, 0xD63F0180},
	{"blrabz x13 -> blr x13", 0xD63F0DBF, 0xD63F01A0},
	{"retaa -> ret", 0xD65F0BFF, armRet},
	{"retab -> ret", 0xD65F0FFF, armRet},
	{"braaz with Rm != 31 (unallocated)", 0xD61F0A11, 0},
	{"ldraa x0, [x1] -> ldr x0, [x1]", 0xF8200420, 0xF9400020},
	{"ldraa x0, [x1, #8] -> ldr x0, [x1, #8]", 0xF8201420, 0xF9400420},
	{"ldrab x2, [sp, #4088] -> ldr x2, [sp, #4088]", 0xF8BFF7E2, 0xF947FFE2},
	{"ldraa x3, [x4, #-8] -> ldur x3, [x4, #-8]", 0xF87FF483, 0xF85F8083},
	{"ldraa x3, [x4, #-256] -> ldur x3, [x4, #-256]", 0xF87E0483, 0xF8500083},
	{"ldraa x3, [x4, #-264]", 0xF87DF483, 0},
	{"ldraa x5, [x6, #16]! -> ldr x5, [x6, #16]!", 0xF8202CC5, 0xF8410CC5},
	{"ldrab x5, [x6, #-4096]!", 0xF8E00CC5, 0},
	{"fjcvtzs w0, d1", 0x1E7E0020, 0},
	{"ldapur x0, [x1, #-3]", 0xD95FD020, 0},
	{"pacibsp (hint: a NOP without PAuth)", 0xD503237F, 0},
	{"ret", armRet, 0},
	{"br x16", 0xD61F0200, 0},
	{"ldr x0, [x1]", 0xF9400020, 0},
	{"eor x0, x1, x2", 0xCA020020, 0},
	{"nop", armNop, 0},
}

func TestPACRewrite(t *testing.T) {
	for _, c := range pacCases {
		got, ok := pacRewrite(c.in)
		if c.want == 0 && ok {
			t.Errorf("%s (%#08x): rewritten to %#08x, should be left", c.asm, c.in, got)
		} else if c.want != 0 && (!ok || got != c.want) {
			t.Errorf("%s (%#08x): got %#08x %v, want %#08x", c.asm, c.in, got, ok, c.want)
		}
		// Idempotent: what it writes is not rewritten again.
		if ok {
			if again, ok2 := pacRewrite(got); ok2 {
				t.Errorf("%s: its rewrite %#08x is rewritten again, to %#08x", c.asm, got, again)
			}
		}
	}
}

func TestPACClass(t *testing.T) {
	for in, want := range map[uint32]string{
		0x9ADF3020: "pac",   // pacga x0, x1, sp
		0xF87DF483: "pac",   // ldraa x3, [x4, #-264]
		0x1E7E0020: "jscvt", // fjcvtzs w0, d1
		0xD95FD020: "rcpc2", // ldapur x0, [x1, #-3]
		0x99000293: "rcpc2", // stlur w19, [x20]
		0xF9400020: "",      // ldr x0, [x1]
	} {
		if got := pacClass(in); got != want {
			t.Errorf("pacClass(%#08x) = %q, want %q", in, got, want)
		}
	}
}

// A Mach-O with __TEXT,__text (instructions) and __TEXT,__const (data), each holding words
// given at their start.
type fakeImage struct {
	vmaddr      uint64 // __TEXT and the header
	textOff     uint32 // the sections' offsets from the header
	constOff    uint32
	text, konst []uint32
	fips        bool // a __TEXT,__fips_hmacs at 0xC00: the self-test hash of __text
}

func (f fakeImage) nsects() int {
	if f.fips {
		return 3
	}
	return 2
}

func (f fakeImage) header() []byte {
	n := uint32(f.nsects())
	b := make([]byte, 32+72+n*80)
	p := binary.LittleEndian
	p.PutUint32(b[0:], machoMagic64)
	p.PutUint32(b[4:], cpuTypeARM64)
	p.PutUint32(b[8:], cpuSubtypeARM64E)
	p.PutUint32(b[12:], 6) // MH_DYLIB
	p.PutUint32(b[16:], 1)
	p.PutUint32(b[20:], 72+n*80)
	seg := b[32:]
	p.PutUint32(seg[0:], lcSegment64)
	p.PutUint32(seg[4:], 72+n*80)
	copy(seg[8:], "__TEXT")
	p.PutUint64(seg[24:], f.vmaddr)
	p.PutUint64(seg[32:], 0x2000)
	p.PutUint32(seg[60:], 5)
	p.PutUint32(seg[64:], n)
	type sect struct {
		name  string
		off   uint32
		n     int
		flags uint32
	}
	sects := []sect{{"__text", f.textOff, len(f.text), 0x80000400}, {"__const", f.constOff, len(f.konst), 0}}
	if f.fips {
		sects = append(sects, sect{"__fips_hmacs", 0xC00, 8, 0})
	}
	for i, s := range sects {
		sect := seg[72+i*80:]
		copy(sect[0:], s.name)
		copy(sect[16:], "__TEXT")
		p.PutUint64(sect[32:], f.vmaddr+uint64(s.off))
		p.PutUint64(sect[40:], uint64(s.n*4))
		p.PutUint32(sect[48:], s.off)
		p.PutUint32(sect[64:], s.flags)
	}
	return b
}

// write puts the image at off in b.
func (f fakeImage) write(b []byte, off int) {
	copy(b[off:], f.header())
	for i, w := range f.text {
		binary.LittleEndian.PutUint32(b[off+int(f.textOff)+i*4:], w)
	}
	for i, w := range f.konst {
		binary.LittleEndian.PutUint32(b[off+int(f.constOff)+i*4:], w)
	}
	if f.fips {
		text := b[off+int(f.textOff) : off+int(f.textOff)+len(f.text)*4]
		copy(b[off+0xC00:], fipsHMAC(text))
	}
}

func words(b []byte, off, n int) []uint32 {
	out := make([]uint32, n)
	for i := range out {
		out[i] = binary.LittleEndian.Uint32(b[off+i*4:])
	}
	return out
}

func sameWords(t *testing.T, what string, got, want []uint32) {
	t.Helper()
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%s word %d: %#08x, want %#08x", what, i, got[i], want[i])
		}
	}
}

func TestRewriteCachePAC(t *testing.T) {
	const base = 0x180000000
	img := fakeImage{
		vmaddr: base + 0x1000, textOff: 0x400, constOff: 0x800,
		text:  []uint32{0xD503237F, 0xDAC10041, 0xD71F0A11, 0xF87DF483, 0x1E7E0020, 0xD65F0FFF},
		konst: []uint32{0xD65F0FFF, 0xDAC10041, 0xD71F0A11},
	}
	b := make([]byte, 0x5000)
	p := binary.LittleEndian
	copy(b, "dyld_v1  arm64e")
	p.PutUint32(b[0x10:], 0x200) // mappingOffset
	p.PutUint32(b[0x14:], 2)
	p.PutUint32(b[0x1C0:], 0x300) // imagesOffset
	p.PutUint32(b[0x1C4:], 1)
	for i, m := range [][4]uint64{{base, 0x4000, 0, 5}, {base + 0x4000, 0x1000, 0x4000, 3}} {
		e := b[0x200+i*32:]
		p.PutUint64(e[0:], m[0])
		p.PutUint64(e[8:], m[1])
		p.PutUint64(e[16:], m[2])
		p.PutUint32(e[24:], uint32(m[3]))
		p.PutUint32(e[28:], uint32(m[3]))
	}
	p.PutUint64(b[0x300:], img.vmaddr)
	img.write(b, 0x1000)
	// Executable bytes in no image: a stub's braa is rewritten, a lone pacia is not.
	p.PutUint32(b[0x3000:], 0xD71F0A11)
	p.PutUint32(b[0x3004:], 0xDAC10041)
	// Data: left.
	p.PutUint32(b[0x4000:], 0xD65F0FFF)

	dir := t.TempDir()
	path := filepath.Join(dir, "dyld_shared_cache_arm64e")
	if err := os.WriteFile(path, b, 0o444); err != nil {
		t.Fatal(err)
	}
	for pass := 0; pass < 2; pass++ { // the second finds nothing more to do
		var c pacCounts
		if err := rewriteCachePAC(dir, &c, nil); err != nil {
			t.Fatal(err)
		}
		if want := []int64{4, 0}[pass]; c.rewritten.Load() != want || c.images.Load() != 1 {
			t.Errorf("pass %d: %s; want %d rewritten in 1 image", pass, c.String(), want)
		}
		if c.pac.Load() != 1 || c.jscvt.Load() != 1 {
			t.Errorf("pass %d: %s; want 1 PAuth and 1 FJCVTZS left", pass, c.String())
		}
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sameWords(t, "__text", words(got, 0x1400, 6),
		[]uint32{0xD503237F, armNop, 0xD61F0200, 0xF87DF483, 0x1E7E0020, armRet})
	sameWords(t, "__const", words(got, 0x1800, 3), img.konst)
	sameWords(t, "stubs", words(got, 0x3000, 2), []uint32{0xD61F0200, 0xDAC10041})
	sameWords(t, "data", words(got, 0x4000, 1), []uint32{0xD65F0FFF})
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o444 {
		t.Errorf("mode %v after, want the file's own", info.Mode().Perm())
	}
}

func TestRewriteMachOFiles(t *testing.T) {
	img := fakeImage{vmaddr: 0x100000000, textOff: 0x400, constOff: 0x800,
		text: []uint32{0xDAC10041, 0xD65F0FFF}, konst: []uint32{0xD65F0FFF}}
	root := t.TempDir()
	p := binary.LittleEndian
	be := binary.BigEndian

	thin := make([]byte, 0x1000)
	img.write(thin, 0)

	// fat: an arm64 slice (left: only arm64e code signs pointers) and an arm64e one.
	fat := make([]byte, 0x3000)
	be.PutUint32(fat[0:], 0xCAFEBABE)
	be.PutUint32(fat[4:], 2)
	for i, a := range [][3]uint32{{cpuTypeARM64, 0, 0x1000}, {cpuTypeARM64, cpuSubtypeARM64E, 0x2000}} {
		e := fat[8+i*20:]
		be.PutUint32(e[0:], a[0])
		be.PutUint32(e[4:], a[1])
		be.PutUint32(e[8:], a[2])
		be.PutUint32(e[12:], 0x1000)
	}
	img.write(fat, 0x1000)
	p.PutUint32(fat[0x1000+8:], 0) // the first slice: plain arm64
	img.write(fat, 0x2000)

	java := []byte{0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 0x34, 0xD6, 0x5F, 0x0F, 0xFF}
	for name, b := range map[string][]byte{"usr/libexec/thin": thin, "fat.dylib": fat, "A.class": java} {
		path := filepath.Join(root, name)
		os.MkdirAll(filepath.Dir(path), 0o755)
		if err := os.WriteFile(path, b, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// No cache in this root: only the files.
	var c pacCounts
	var files []string
	filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if d.Type().IsRegular() {
			files = append(files, p)
		}
		return nil
	})
	for _, f := range files {
		b, _ := os.ReadFile(f)
		if s := machoSlices(b[:min(len(b), 8+32*8)], int64(len(b))); len(s) > 0 {
			if err := rewriteMachOFile(f, s, &c); err != nil {
				t.Fatal(err)
			}
		}
	}
	if c.files.Load() != 2 || c.rewritten.Load() != 4 {
		t.Errorf("%s; want 4 rewritten in 2 files", c.String())
	}
	got, _ := os.ReadFile(filepath.Join(root, "usr/libexec/thin"))
	sameWords(t, "thin __text", words(got, 0x400, 2), []uint32{armNop, armRet})
	sameWords(t, "thin __const", words(got, 0x800, 1), []uint32{0xD65F0FFF})
	got, _ = os.ReadFile(filepath.Join(root, "fat.dylib"))
	sameWords(t, "fat arm64 __text", words(got, 0x1400, 2), []uint32{0xDAC10041, 0xD65F0FFF})
	sameWords(t, "fat arm64e __text", words(got, 0x2400, 2), []uint32{armNop, armRet})
	got, _ = os.ReadFile(filepath.Join(root, "A.class"))
	sameWords(t, "a Java class", words(got, 8, 1), []uint32{0xFF0F5FD6})
}

// corecrypto's self-test hash of its __text: made that of the rewritten code, in a fresh
// image and in one an earlier fwprep rewrote leaving the hash as it was; a hash over
// something else is left.
func TestFIPSHash(t *testing.T) {
	img := fakeImage{vmaddr: 0x100000000, textOff: 0x400, constOff: 0x800, fips: true,
		text: []uint32{0xDAC10041, 0xD65F0FFF, 0xD503201F}, konst: []uint32{1}}
	root := t.TempDir()
	path := filepath.Join(root, "libcorecrypto.dylib")
	b := make([]byte, 0x1000)
	img.write(b, 0)
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
	check := func(what string, wantFixed int64) {
		t.Helper()
		var c pacCounts
		if err := rewriteMachOFile(path, []int64{0}, &c); err != nil {
			t.Fatal(err)
		}
		got, _ := os.ReadFile(path)
		if !bytes.Equal(got[0xC00:0xC20], fipsHMAC(got[0x400:0x40C])) || c.fips.Load() != wantFixed {
			t.Errorf("%s: hash %x, of the code %x; %d made right, want %d", what, got[0xC00:0xC20],
				fipsHMAC(got[0x400:0x40C]), c.fips.Load(), wantFixed)
		}
	}
	check("fresh", 1)
	check("again", 0)

	// As the first fwprep pac left it: rewritten code, the firmware's hash (one it knows).
	b, _ = os.ReadFile(path)
	orig, _ := hex.DecodeString("8161cfb88490c3d436b0d85932460afa4f90dc4cc9fb652aa4e6fbe090c6cef4")
	copy(b[0xC00:], orig)
	os.WriteFile(path, b, 0o644)
	check("rewritten earlier", 1)

	// A hash over something else: left.
	b, _ = os.ReadFile(path)
	copy(b[0xC00:], bytes.Repeat([]byte{7}, 32))
	os.WriteFile(path, b, 0o644)
	var c pacCounts
	rewriteMachOFile(path, []int64{0}, &c)
	if got, _ := os.ReadFile(path); !bytes.Equal(got[0xC00:0xC20], bytes.Repeat([]byte{7}, 32)) {
		t.Errorf("a hash over something else was changed")
	}
}
