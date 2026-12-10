// SPDX-License-Identifier: GPL-3.0-or-later

// The Armv8.3 and 8.4 instructions of iOS's arm64e code that an older processor lacks,
// emulated in ikernel's SIGILL handler (kernel/signals.cpp): pointer authentication outside
// the HINT space (PAuth), FJCVTZS (JSCVT) and the unscaled release-consistent loads and
// stores LDAPUR*/STLUR* (LRCPC2). `fwprep pac` rewrites the pointer-authentication ones in
// the firmware ahead of the boot (tools/fwprep/pac.go, where the reasons are); these are
// what reach the handler: the forms with no one-instruction stand-in, FJCVTZS, and code
// fwprep never saw (made at run time, or from outside the firmware).
//
// As with the keys off: a PAC* leaves its pointer, an AUT* passes it, a branch or load
// through a signed pointer uses it as it is, and PACGA is EOR, as fwprep rewrites it.
//
// Functions of the registers alone, so that tests/host/insntest.cpp runs them anywhere.
#pragma once

#include <cmath>
#include <cstdint>
#include <cstring>

namespace idroid::insn {

constexpr uint32_t kNop = 0xD503201Fu;
constexpr uint32_t kRet = 0xD65F03C0u;

// The Armv8.0 instruction that does what `w` does with the pointer-authentication keys
// off, or 0: pacRewrite in tools/fwprep/pac.go, rule for rule.
inline uint32_t pac_rewrite(uint32_t w) {
  const uint32_t rn = (w >> 5) & 31, rm = (w >> 16) & 31;
  if ((w & 0xFFFFC000u) == 0xDAC10000u)  // PACIA..AUTDB Xd, Xn|SP; PACIZA..AUTDZB Xd
    return ((w >> 13) & 1) && rn != 31 ? 0 : kNop;
  if ((w & 0xFFFFFBE0u) == 0xDAC143E0u) return kNop;  // XPACI, XPACD
  if ((w & 0xFFE0FC00u) == 0x9AC03000u)                // PACGA Xd, Xn, Xm|SP -> EOR
    return rm == 31 ? 0 : 0xCA000000u | (w & 0x001F03FFu);
  if ((w & 0xFE9FF800u) == 0xD61F0800u) {  // BRAA(Z)/BRAB(Z), BLRAA(Z)/BLRAB(Z), RETAA/RETAB
    const uint32_t opc = (w >> 21) & 3;
    const bool zero = ((w >> 24) & 1) == 0;
    if (opc == 3 || (zero && (w & 31) != 31)) return 0;
    if (opc == 2) return zero && rn == 31 ? kRet : 0;
    return 0xD61F0000u | opc << 21 | rn << 5;
  }
  if ((w & 0xFF200400u) == 0xF8200400u) {  // LDRAA/LDRAB Xt, [Xn|SP, #simm10*8]{!}
    const uint32_t rt = w & 31;
    const int32_t off = (static_cast<int32_t>((((w >> 22) & 1) << 9 | ((w >> 12) & 0x1FF)) << 22) >> 22) * 8;
    const bool writeback = (w >> 11) & 1;
    if (!writeback && off >= 0) return 0xF9400000u | static_cast<uint32_t>(off / 8) << 10 | rn << 5 | rt;
    if (!writeback && off >= -256) return 0xF8400000u | (static_cast<uint32_t>(off) & 0x1FF) << 12 | rn << 5 | rt;
    if (writeback && off >= -256 && off <= 255)
      return 0xF8400C00u | (static_cast<uint32_t>(off) & 0x1FF) << 12 | rn << 5 | rt;
    return 0;
  }
  return 0;
}

// JavaScript's ToInt32, as FJCVTZS computes it; *exact is its Z flag: the value was an
// integer in int32's range, and not -0.
inline int32_t js_to_int32(double v, bool* exact) {
  if (!std::isfinite(v)) {
    *exact = false;
    return 0;
  }
  const double t = std::trunc(v);
  *exact = t == v && t >= -2147483648.0 && t <= 2147483647.0 && !(v == 0 && std::signbit(v));
  double m = std::fmod(t, 4294967296.0);  // exact, in (-2^32, 2^32)
  if (m < 0) m += 4294967296.0;
  return static_cast<int32_t>(static_cast<uint32_t>(m));
}

// A thread's registers, as the signal frame holds them.
struct Cpu {
  uint64_t* x;        // x0..x30
  uint64_t* sp;
  uint64_t* pc;
  uint64_t* pstate;   // NZCV in bits 31..28
  const void* v;      // v0..v31, 16 bytes each (the frame's FPSIMD record); null if not found
};

namespace detail {
inline uint64_t xr(const Cpu& c, uint32_t n) { return n == 31 ? 0 : c.x[n]; }       // Xn, 31: XZR
inline uint64_t xsp(const Cpu& c, uint32_t n) { return n == 31 ? *c.sp : c.x[n]; }  // Xn|SP
inline void set(Cpu& c, uint32_t n, uint64_t v) {
  if (n != 31) c.x[n] = v;
}
inline int64_t sext(uint64_t v, unsigned bits) { return static_cast<int64_t>(v << (64 - bits)) >> (64 - bits); }
}  // namespace detail

// Executes `w` at *c.pc if it is one of these; false if not (pc is then as it was).
// Memory is read and written as the guest's own instruction would: a bad address faults
// here, in the handler.
inline bool emulate(uint32_t w, Cpu& c) {
  using namespace detail;
  const uint32_t rd = w & 31, rn = (w >> 5) & 31, rm = (w >> 16) & 31;
  const uint64_t pc = *c.pc;

  if ((w & 0xFFE0FC00u) == 0x9AC03000u) {  // PACGA, with Xm or SP
    set(c, rd, xr(c, rn) ^ xsp(c, rm));
    *c.pc = pc + 4;
    return true;
  }
  if ((w & 0xFF200400u) == 0xF8200400u) {  // LDRAA/LDRAB, any offset
    const int64_t off = sext(((w >> 22) & 1) << 9 | ((w >> 12) & 0x1FF), 10) * 8;
    const uint64_t addr = xsp(c, rn) + static_cast<uint64_t>(off);
    uint64_t v;
    memcpy(&v, reinterpret_cast<const void*>(addr), 8);
    if ((w >> 11) & 1) {
      if (rn == 31) *c.sp = addr;
      else c.x[rn] = addr;
    }
    set(c, rd, v);
    *c.pc = pc + 4;
    return true;
  }
  if (const uint32_t r = pac_rewrite(w)) {
    if (r == kNop) {
      *c.pc = pc + 4;
      return true;
    }
    if ((r & 0xFF9FFC1Fu) == 0xD61F0000u) {  // br/blr/ret Xn
      const uint64_t target = xr(c, (r >> 5) & 31);
      if (((r >> 21) & 3) == 1) c.x[30] = pc + 4;  // blr
      *c.pc = target;
      return true;
    }
    return false;  // the rest was handled above
  }
  if ((w & 0xFFFFFC00u) == 0x1E7E0000u) {  // FJCVTZS Wd, Dn
    if (!c.v) return false;
    double d;
    memcpy(&d, static_cast<const uint8_t*>(c.v) + rn * 16, 8);
    bool exact;
    set(c, rd, static_cast<uint32_t>(js_to_int32(d, &exact)));
    *c.pstate = (*c.pstate & ~0xF0000000ull) | (exact ? 1ull << 30 : 0);
    *c.pc = pc + 4;
    return true;
  }
  if ((w & 0x3F200C00u) == 0x19000000u) {  // LDAPUR*/STLUR* Rt, [Xn|SP, #simm9]
    const uint32_t size = w >> 30, opc = (w >> 22) & 3;
    if ((opc == 2 && size == 3) || (opc == 3 && size >= 2)) return false;
    void* addr = reinterpret_cast<void*>(xsp(c, rn) + static_cast<uint64_t>(sext((w >> 12) & 0x1FF, 9)));
    const uint64_t v = xr(c, rd);
    if (opc == 0) {  // STLUR: a release store (STLR, Armv8.0)
      switch (size) {
        case 0: __atomic_store_n(static_cast<uint8_t*>(addr), static_cast<uint8_t>(v), __ATOMIC_RELEASE); break;
        case 1: __atomic_store_n(static_cast<uint16_t*>(addr), static_cast<uint16_t>(v), __ATOMIC_RELEASE); break;
        case 2: __atomic_store_n(static_cast<uint32_t*>(addr), static_cast<uint32_t>(v), __ATOMIC_RELEASE); break;
        default: __atomic_store_n(static_cast<uint64_t*>(addr), v, __ATOMIC_RELEASE); break;
      }
    } else {  // LDAPUR*: an acquire load (LDAR, Armv8.0: stronger than RCpc, which is allowed)
      uint64_t got;
      switch (size) {
        case 0: got = __atomic_load_n(static_cast<uint8_t*>(addr), __ATOMIC_ACQUIRE); break;
        case 1: got = __atomic_load_n(static_cast<uint16_t*>(addr), __ATOMIC_ACQUIRE); break;
        case 2: got = __atomic_load_n(static_cast<uint32_t*>(addr), __ATOMIC_ACQUIRE); break;
        default: got = __atomic_load_n(static_cast<uint64_t*>(addr), __ATOMIC_ACQUIRE); break;
      }
      if (opc == 2) got = static_cast<uint64_t>(sext(got, 8u << size));                       // to 64 bits
      if (opc == 3) got = static_cast<uint32_t>(static_cast<int32_t>(sext(got, 8u << size)));  // to 32 bits
      set(c, rd, got);
    }
    *c.pc = pc + 4;
    return true;
  }
  return false;
}

}  // namespace idroid::insn
