// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// Pointer authentication rewritten for a processor without it (Armv8.0 to 8.2).
//
// iOS's arm64e code signs and authenticates pointers with the Armv8.3 PAuth instructions.
// Where the processor has them, ikernel switches the keys off (PR_PAC_SET_ENABLED_KEYS,
// kernel/signals.cpp): a PAC* then leaves its pointer as it was and an AUT* passes it. A
// processor without PAuth runs the instructions in the HINT space (pacibsp, autibsp,
// paciasp, xpaclri, pacia1716...) as NOPs, which is the same thing, but every other one is
// undefined there and stops the program (SIGILL). This rewrites those, once, into the
// Armv8.0 instruction that does what they do with the keys off:
//
//	PACIA..AUTDB, PACIZA..AUTDZB, XPACI, XPACD  ->  nop        (the pointer as it was)
//	BRAA, BRAB, BRAAZ, BRABZ                    ->  br  Xn
//	BLRAA, BLRAB, BLRAAZ, BLRABZ                ->  blr Xn
//	RETAA, RETAB                                ->  ret
//	LDRAA, LDRAB Xt, [Xn, #off]{!}              ->  ldr/ldur Xt, [Xn, #off]{!}  where it fits
//	PACGA Xd, Xn, Xm                            ->  eor Xd, Xn, Xm
//
// PACGA computes a code with the generic key, which no switch turns off. The guest only
// compares a code with another made from the same values, so any function of them does: EOR
// is one, and ikernel's emulation (kernel/insn_emu.h) uses the same, so the two agree. (A
// real code has its low 32 bits clear; EOR's do not.)
//
// What has no one-instruction stand-in stays, for ikernel's SIGILL handler to emulate:
// LDRAA with writeback beyond ±256 or a negative offset below -256, PACGA with SP as Xm,
// and FJCVTZS (JSCVT, JavaScript's double-to-int32), whose one instruction becomes several.
// ikernel also emulates what fwprep never sees: code made at run time (JIT) and code from
// outside the firmware.
//
// Only instructions are rewritten: words in sections marked as holding instructions, found
// through each image's load commands. Elsewhere one of these encodings may be a constant
// that only looks like one: with 10 to 18 free bits per class, a few GB of data would hold
// thousands. In the shared cache, the executable bytes that belong to no image (the
// branch islands and stubs the cache builder adds) are code alone; there only the exact
// words of stubs are rewritten: braa/brab x16, x17, braaz/brabz x16 and retaa/retab.
//
// corecrypto checks its own code at boot: launchd's boot task `fips` (/usr/libexec/
// cc_fips_test) runs its FIPS self-test, which compares an HMAC-SHA256 (empty key) of
// libcorecrypto's __TEXT,__text with the one stored in its __TEXT,__fips_hmacs, and launchd
// stops the boot when they differ. Where an image's stored hash is that of its __text before
// the rewrite, it is made that of its __text after. (Not every __fips_hmacs is: those of
// libcorecrypto_noasm and _trace match nothing even in the firmware as it comes.)
//
// Rewriting is idempotent: what it writes matches none of the encodings it rewrites, so a
// root can be gone over again (`fwprep pac`). It leaves pacVersion in the cache's directory
// (pacMark), for the app to bring a root an older one rewrote up to date.

const (
	armNop = 0xD503201F
	armRet = 0xD65F03C0

	pacVersion = "2" // 2: corecrypto's self-test hash made right (fipsBeforePAC)
	pacMark    = ".idroid-pac"
)

// fipsBeforePAC are stored self-test hashes over code as the firmware has it: that of
// libcorecrypto in iOS 27.2.1 (24B156). A root that pacVersion 1 rewrote kept it over the
// rewritten code; seen again, it is made right.
var fipsBeforePAC = map[string]bool{
	"8161cfb88490c3d436b0d85932460afa4f90dc4cc9fb652aa4e6fbe090c6cef4": true,
}

func fipsHMAC(text []byte) []byte {
	m := hmac.New(sha256.New, nil)
	m.Write(text)
	return m.Sum(nil)
}

// fipsCheck says whether an image's stored self-test hash covers its __text as it is, or
// as the firmware had it: one to make right after the rewrite.
func fipsCheck(text, stored []byte) bool {
	return text != nil && len(stored) == 32 &&
		(bytes.Equal(fipsHMAC(text), stored) || fipsBeforePAC[hex.EncodeToString(stored)])
}

// fipsFix makes the stored hash that of the rewritten __text.
func fipsFix(text, stored []byte, c *pacCounts) {
	if h := fipsHMAC(text); !bytes.Equal(h, stored) {
		copy(stored, h)
		c.fips.Add(1)
	}
}

// pacRewrite returns the Armv8.0 instruction that does what w does with the pointer-
// authentication keys off, if w is a PAuth instruction outside the HINT space that one
// instruction can stand in for. kernel/insn_emu.h has the same rules (pac_rewrite).
func pacRewrite(w uint32) (uint32, bool) {
	rn, rm := w>>5&31, w>>16&31
	switch {
	case w&0xFFFFC000 == 0xDAC10000: // PACIA..AUTDB Xd, Xn|SP; PACIZA..AUTDZB Xd
		if w>>13&1 == 1 && rn != 31 { // a Z form, Rn must be 11111
			return 0, false
		}
		return armNop, true
	case w&0xFFFFFBE0 == 0xDAC143E0: // XPACI, XPACD Xd
		return armNop, true
	case w&0xFFE0FC00 == 0x9AC03000: // PACGA Xd, Xn, Xm|SP
		if rm == 31 { // SP: eor would read XZR
			return 0, false
		}
		return 0xCA000000 | w&0x001F03FF, true
	case w&0xFE9FF800 == 0xD61F0800: // BRAA(Z), BRAB(Z), BLRAA(Z), BLRAB(Z), RETAA, RETAB
		opc, zero := w>>21&3, w>>24&1 == 0
		switch {
		case opc == 3:
			return 0, false
		case zero && w&31 != 31: // BRAAZ..BLRABZ: Rm must be 11111
			return 0, false
		case opc == 2: // RETAA, RETAB: Rn and Rm 11111, no non-Z form
			if !zero || rn != 31 {
				return 0, false
			}
			return armRet, true
		}
		return 0xD61F0000 | opc<<21 | rn<<5, true
	case w&0xFF200400 == 0xF8200400: // LDRAA, LDRAB Xt, [Xn|SP, #simm10*8]{!}
		rt := w & 31
		off := int32((w>>22&1)<<9|w>>12&0x1FF) << 22 >> 22 * 8
		writeback := w>>11&1 == 1
		switch {
		case !writeback && off >= 0: // ldr Xt, [Xn, #off]: 0..32760, ours reach 4088
			return 0xF9400000 | uint32(off/8)<<10 | rn<<5 | rt, true
		case !writeback && off >= -256: // ldur Xt, [Xn, #off]
			return 0xF8400000 | uint32(off)&0x1FF<<12 | rn<<5 | rt, true
		case writeback && off >= -256 && off <= 255: // ldr Xt, [Xn, #off]!
			return 0xF8400C00 | uint32(off)&0x1FF<<12 | rn<<5 | rt, true
		}
		return 0, false
	}
	return 0, false
}

// pacClass says what ikernel emulates of what pacRewrite leaves: "pac" for a PAuth form
// with no stand-in, "jscvt" for FJCVTZS, "rcpc2" for LDAPUR*/STLUR* (Armv8.4, which iOS's
// code may use and the app does not check), "" for anything else. For the counts.
func pacClass(w uint32) string {
	switch {
	case w&0xFFE0FC00 == 0x9AC03000, w&0xFF200400 == 0xF8200400:
		return "pac"
	case w&0xFFFFFC00 == 0x1E7E0000:
		return "jscvt"
	case w&0x3F200C00 == 0x19000000:
		return "rcpc2"
	}
	return ""
}

// stubWord says whether w is one of the exact words of a stub, the only ones rewritten in
// executable bytes outside every image's sections.
func stubWord(w uint32) bool {
	switch w {
	case 0xD71F0A11, 0xD71F0E11, // braa, brab x16, x17
		0xD61F0A1F, 0xD61F0E1F, // braaz, brabz x16
		0xD65F0BFF, 0xD65F0FFF: // retaa, retab
		return true
	}
	return false
}

type pacCounts struct {
	rewritten, pac, jscvt, rcpc2 atomic.Int64
	images, files, fips          atomic.Int64
}

func (c *pacCounts) String() string {
	return fmt.Sprintf("rewrote %d instructions (%d cache images, %d files), %d self-test hashes made right; "+
		"left for ikernel to emulate: %d PAuth, %d FJCVTZS, %d LDAPUR/STLUR",
		c.rewritten.Load(), c.images.Load(), c.files.Load(), c.fips.Load(), c.pac.Load(), c.jscvt.Load(), c.rcpc2.Load())
}

// rewriteCode rewrites the instructions in code, a run of whole instructions.
func rewriteCode(code []byte, c *pacCounts) {
	var rewritten, left [3]int64
	for i := 0; i+4 <= len(code); i += 4 {
		w := le.Uint32(code[i:])
		if r, ok := pacRewrite(w); ok {
			le.PutUint32(code[i:], r)
			rewritten[0]++
			continue
		}
		switch pacClass(w) {
		case "pac":
			left[0]++
		case "jscvt":
			left[1]++
		case "rcpc2":
			left[2]++
		}
	}
	c.rewritten.Add(rewritten[0])
	c.pac.Add(left[0])
	c.jscvt.Add(left[1])
	c.rcpc2.Add(left[2])
}

func rewriteStubs(code []byte, c *pacCounts) {
	n := int64(0)
	for i := 0; i+4 <= len(code); i += 4 {
		if w := le.Uint32(code[i:]); stubWord(w) {
			r, _ := pacRewrite(w)
			le.PutUint32(code[i:], r)
			n++
		}
	}
	c.rewritten.Add(n)
}

// Mach-O, as much as this needs.
const (
	machoMagic64      = 0xFEEDFACF
	cpuTypeARM64      = 0x0100000C
	cpuSubtypeARM64E  = 2
	lcSegment64       = 0x19
	lcEncryptionInfo  = 0x2C
	sectInstructions  = 0x80000400 // S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS
	sectTypeMask      = 0xFF
	sectZeroFill      = 0x1
	sectGBZeroFill    = 0xC
	sectThreadZeroFil = 0x12
)

type section struct {
	seg, name  string
	addr, size uint64
	offset     uint32 // in the file, from the start of the Mach-O
	code       bool
}

// sections reads the sections of a 64-bit Mach-O whose header and load commands are hdr
// (the 32-byte header, then sizeofcmds bytes). ok is false for anything else, or one that
// is encrypted.
func sections(hdr []byte) (out []section, ok bool) {
	if len(hdr) < 32 || le.Uint32(hdr) != machoMagic64 {
		return nil, false
	}
	ncmds, size := le.Uint32(hdr[16:]), le.Uint32(hdr[20:])
	if uint64(size) > uint64(len(hdr)-32) {
		return nil, false
	}
	cmds := hdr[32 : 32+size]
	for i, at := uint32(0), uint32(0); i < ncmds && at+8 <= size; i++ {
		cmd, n := le.Uint32(cmds[at:]), le.Uint32(cmds[at+4:])
		if n < 8 || n > size-at {
			return nil, false
		}
		switch cmd {
		case lcEncryptionInfo:
			if n >= 20 && le.Uint32(cmds[at+16:]) != 0 { // cryptid
				return nil, false
			}
		case lcSegment64:
			if n < 72 {
				return nil, false
			}
			nsects := le.Uint32(cmds[at+64:])
			for s := uint32(0); s < nsects && 72+(s+1)*80 <= n; s++ {
				p := cmds[at+72+s*80:]
				flags := le.Uint32(p[64:])
				t := flags & sectTypeMask
				zero := t == sectZeroFill || t == sectGBZeroFill || t == sectThreadZeroFil
				out = append(out, section{seg: cstr(p[16:32]), name: cstr(p[0:16]),
					addr: le.Uint64(p[32:]), size: le.Uint64(p[40:]), offset: le.Uint32(p[48:]),
					code: flags&sectInstructions != 0 && !zero})
			}
		}
		at += n
	}
	return out, true
}

// ---- the shared cache ----

type cacheRegion struct {
	addr uint64
	b    []byte // the mapping's bytes in its file
	exec bool

	mu      sync.Mutex
	covered [][2]uint64 // the images' sections in it, [from, to)
}

func (r *cacheRegion) bytes(addr, size uint64) []byte {
	if addr < r.addr || addr-r.addr > uint64(len(r.b)) || size > uint64(len(r.b))-(addr-r.addr) {
		return nil
	}
	return r.b[addr-r.addr : addr-r.addr+size]
}

// rewriteCachePAC rewrites the shared cache in dir: the main file and its subcaches, as
// fwprep cache leaves them (cacheFileName).
func rewriteCachePAC(dir string, c *pacCounts, progress func(done, total int)) error {
	all, err := filepath.Glob(filepath.Join(dir, "dyld_shared_cache_arm64e*"))
	if err != nil {
		return err
	}
	var main []byte
	var regions []*cacheRegion
	for _, p := range all {
		if !cacheFileName.MatchString(filepath.Base(p)) {
			continue
		}
		b, unmap, err := mapWritable(p)
		if err != nil {
			return err
		}
		defer unmap()
		if len(b) < 0x200 || !strings.HasPrefix(string(b[:7]), "dyld_v1") {
			continue
		}
		if filepath.Base(p) == "dyld_shared_cache_arm64e" {
			main = b
		}
		for _, m := range plainMappings(b) {
			if m.foff+m.size > uint64(len(b)) {
				return fmt.Errorf("%s: mapping at %#x past the end of the file", filepath.Base(p), m.addr)
			}
			regions = append(regions, &cacheRegion{addr: m.addr, b: b[m.foff : m.foff+m.size], exec: m.initp&4 != 0})
		}
	}
	if main == nil {
		return fmt.Errorf("no dyld_shared_cache_arm64e in %s", dir)
	}
	sort.Slice(regions, func(i, j int) bool { return regions[i].addr < regions[j].addr })
	find := func(addr uint64) *cacheRegion {
		i := sort.Search(len(regions), func(i int) bool { return regions[i].addr > addr }) - 1
		if i < 0 || addr-regions[i].addr >= uint64(len(regions[i].b)) {
			return nil
		}
		return regions[i]
	}

	// The images: imagesOffset/Count where the header has them (mappingOffset past them),
	// else the older pair.
	imagesAt, countAt := 0x1C0, 0x1C4
	if le.Uint32(main[0x10:]) < 0x1C8 {
		imagesAt, countAt = 0x18, 0x1C
	}
	off, count := le.Uint32(main[imagesAt:]), le.Uint32(main[countAt:])
	if count > 100000 || uint64(off)+uint64(count)*32 > uint64(len(main)) {
		return fmt.Errorf("image list at %#x (%d) not in the main file", off, count)
	}

	var done atomic.Int64
	var failure error
	var failMu sync.Mutex
	next := make(chan uint64)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for addr := range next {
				if err := rewriteCacheImage(addr, find, c); err != nil {
					failMu.Lock()
					if failure == nil {
						failure = err
					}
					failMu.Unlock()
				}
				if n := int(done.Add(1)); progress != nil && n%64 == 0 {
					progress(n, int(count))
				}
			}
		}()
	}
	for i := uint32(0); i < count; i++ {
		next <- le.Uint64(main[off+i*32:])
	}
	close(next)
	wg.Wait()
	if failure != nil {
		return failure
	}

	// What belongs to no image: the branch islands and stubs.
	for _, r := range regions {
		if !r.exec {
			continue
		}
		sort.Slice(r.covered, func(i, j int) bool { return r.covered[i][0] < r.covered[j][0] })
		at := r.addr
		for _, s := range append(r.covered, [2]uint64{r.addr + uint64(len(r.b)), 0}) {
			if s[0] > at {
				rewriteStubs(r.bytes(at, s[0]-at), c)
			}
			at = max(at, s[1])
		}
	}
	if progress != nil {
		progress(int(count), int(count))
	}
	return os.WriteFile(filepath.Join(dir, pacMark), []byte(pacVersion+"\n"), 0o644)
}

func rewriteCacheImage(addr uint64, find func(uint64) *cacheRegion, c *pacCounts) error {
	r := find(addr)
	if r == nil {
		return fmt.Errorf("image at %#x in no mapping", addr)
	}
	h := r.bytes(addr, 32)
	if h == nil || le.Uint32(h) != machoMagic64 {
		return fmt.Errorf("image at %#x: no Mach-O header", addr)
	}
	hdr := r.bytes(addr, 32+uint64(le.Uint32(h[20:])))
	if hdr == nil {
		return fmt.Errorf("image at %#x: load commands past its mapping", addr)
	}
	sects, ok := sections(hdr)
	if !ok {
		return fmt.Errorf("image at %#x: load commands not understood", addr)
	}
	c.images.Add(1)
	var code [][]byte
	var text, fips []byte
	for _, s := range sects {
		if s.size == 0 {
			continue
		}
		sr := find(s.addr)
		if sr == nil {
			continue // a zero-fill section, or one the cache left out
		}
		sr.mu.Lock()
		sr.covered = append(sr.covered, [2]uint64{s.addr, s.addr + s.size})
		sr.mu.Unlock()
		if s.seg == "__TEXT" && s.name == "__fips_hmacs" {
			fips = sr.bytes(s.addr, s.size)
		}
		if !s.code || !sr.exec {
			continue
		}
		b := sr.bytes(s.addr, s.size&^3)
		if b == nil {
			return fmt.Errorf("image at %#x: section at %#x past its mapping", addr, s.addr)
		}
		if s.seg == "__TEXT" && s.name == "__text" {
			text = sr.bytes(s.addr, s.size)
		}
		code = append(code, b)
	}
	fixFIPS := fipsCheck(text, fips)
	for _, b := range code {
		rewriteCode(b, c)
	}
	if fixFIPS {
		fipsFix(text, fips, c)
	}
	return nil
}

// ---- the root's own Mach-O files ----

// machoSlices returns where the arm64e Mach-Os of a thin or fat file start, from its first
// bytes (at least 8 + 32 * 8 of them for a fat file's arches, or all there is).
func machoSlices(head []byte, size int64) []int64 {
	if len(head) < 8 {
		return nil
	}
	if le.Uint32(head) == machoMagic64 {
		if le.Uint32(head[4:]) == cpuTypeARM64 && le.Uint32(head[8:])&0xFF == cpuSubtypeARM64E {
			return []int64{0}
		}
		return nil
	}
	be := func(b []byte) uint32 { return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]) }
	magic, n := be(head), be(head[4:])
	if (magic != 0xCAFEBABE && magic != 0xCAFEBABF) || n == 0 || n > 8 { // a Java class has its version here
		return nil
	}
	entry := uint32(20)
	if magic == 0xCAFEBABF {
		entry = 32
	}
	var out []int64
	for i := uint32(0); i < n; i++ {
		e := 8 + i*entry
		if uint64(e+entry) > uint64(len(head)) {
			return nil
		}
		a := head[e:]
		if be(a) != cpuTypeARM64 || be(a[4:])&0xFF != cpuSubtypeARM64E {
			continue
		}
		var at int64
		if magic == 0xCAFEBABF {
			at = int64(be(a[8:]))<<32 | int64(be(a[12:]))
		} else {
			at = int64(be(a[8:]))
		}
		if at > 0 && at < size {
			out = append(out, at)
		}
	}
	return out
}

func rewriteMachOFile(path string, starts []int64, c *pacCounts) error {
	b, unmap, err := mapWritable(path)
	if err != nil {
		return err
	}
	defer unmap()
	for _, at := range starts {
		m := b[at:]
		if len(m) < 32 || le.Uint32(m) != machoMagic64 {
			continue
		}
		hdr := m[:min(uint64(len(m)), 32+uint64(le.Uint32(m[20:])))]
		sects, ok := sections(hdr)
		if !ok {
			continue
		}
		var text, fips []byte
		for _, s := range sects {
			if s.size == 0 || uint64(s.offset)+s.size > uint64(len(m)) {
				continue
			}
			switch {
			case s.seg == "__TEXT" && s.name == "__text" && s.code:
				text = m[s.offset : uint64(s.offset)+s.size]
			case s.seg == "__TEXT" && s.name == "__fips_hmacs":
				fips = m[s.offset : uint64(s.offset)+s.size]
			}
		}
		fixFIPS := fipsCheck(text, fips)
		for _, s := range sects {
			if s.code && s.size > 0 && uint64(s.offset)+s.size <= uint64(len(m)) {
				rewriteCode(m[s.offset:uint64(s.offset)+s.size&^3], c)
			}
		}
		if fixFIPS {
			fipsFix(text, fips, c)
		}
	}
	c.files.Add(1)
	return nil
}

// rewriteRootPAC rewrites the shared cache of the root and every arm64e Mach-O in it.
func rewriteRootPAC(root string, c *pacCounts, progress func(done, total int)) error {
	if err := rewriteCachePAC(filepath.Join(root, cacheDir), c, nil); err != nil {
		return fmt.Errorf("shared cache: %w", err)
	}
	type file struct {
		path   string
		slices []int64
	}
	var files []file
	head := make([]byte, 8+32*8)
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		n, _ := io.ReadFull(f, head)
		info, err := f.Stat()
		f.Close()
		if err != nil {
			return err
		}
		if s := machoSlices(head[:n], info.Size()); len(s) > 0 {
			files = append(files, file{p, s})
		}
		return nil
	})
	if err != nil {
		return err
	}
	var done atomic.Int64
	var failure error
	var mu sync.Mutex
	next := make(chan file)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for f := range next {
				err := rewriteMachOFile(f.path, f.slices, c)
				mu.Lock()
				if err != nil && failure == nil {
					failure = fmt.Errorf("%s: %w", f.path, err)
				}
				if n := int(done.Add(1)); progress != nil {
					progress(n, len(files))
				}
				mu.Unlock()
			}
		}()
	}
	for _, f := range files {
		next <- f
	}
	close(next)
	wg.Wait()
	return failure
}

// mapWritable maps a file shared and writable, giving its owner write permission for it
// where the file lacks it (as some of the firmware's do) and taking it back after.
func mapWritable(path string) (b []byte, unmap func(), err error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, nil, err
	}
	restore := func() {}
	if mode := info.Mode().Perm(); mode&0o200 == 0 {
		if err := os.Chmod(path, mode|0o200); err != nil {
			return nil, nil, err
		}
		restore = func() { os.Chmod(path, mode) }
	}
	b, unmapFile, err := mmapShared(path)
	if err != nil {
		restore()
		return nil, nil, err
	}
	return b, func() { unmapFile(); restore() }, nil
}

// hostLacksPAuth says whether fwprep runs on an arm64 processor without PAuth (both the
// address and the generic keys): the device the root is made on, where the app runs it.
func hostLacksPAuth() bool {
	if runtime.GOARCH != "arm64" || (runtime.GOOS != "linux" && runtime.GOOS != "android") {
		return false
	}
	b, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if i := strings.IndexByte(line, ':'); i > 0 && strings.HasPrefix(line, "Features") {
			f := strings.Fields(line[i+1:])
			return !slices.Contains(f, "paca") || !slices.Contains(f, "pacg")
		}
	}
	return false
}

// pacWanted reads a -pac flag: on, off, or auto (where this processor lacks PAuth).
func pacWanted(mode string) (bool, error) {
	switch mode {
	case "on":
		return true, nil
	case "off":
		return false, nil
	case "auto":
		return hostLacksPAuth(), nil
	}
	return false, fmt.Errorf("-pac %q: on, off or auto", mode)
}

// The shared cache's directory in a root.
const cacheDir = "private/preboot/Cryptexes/OS/System/Library/Caches/com.apple.dyld"

func pacCmd(args []string) error {
	fl := flag.NewFlagSet("pac", flag.ExitOnError)
	cacheOnly := fl.Bool("cache", false, "DIR is a prepared shared cache's directory, not a root")
	fl.Parse(args)
	if fl.NArg() != 1 {
		usage()
	}
	var c pacCounts
	progress := func(done, total int) { fmt.Printf("progress %d %d\n", done, total) }
	var err error
	if *cacheOnly {
		err = rewriteCachePAC(fl.Arg(0), &c, progress)
	} else {
		err = rewriteRootPAC(fl.Arg(0), &c, progress)
	}
	fmt.Fprintln(os.Stderr, "pac:", c.String())
	return err
}
