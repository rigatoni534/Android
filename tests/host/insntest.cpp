// SPDX-License-Identifier: GPL-3.0-or-later

// Test of kernel/insn_emu.h, the emulation of what a processor without PAuth, JSCVT or
// LRCPC2 lacks. It has no other part of ikernel, so it builds and runs anywhere:
//   c++ -std=c++20 -O2 tests/host/insntest.cpp -o insntest && ./insntest
// Built for arm64 with Armv8.3 (-march=armv8.3-a, run on such a processor or under
// qemu-aarch64 -cpu max), it also checks js_to_int32 against the processor's FJCVTZS.
#include <cinttypes>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <limits>
#include <random>

#include "../../kernel/insn_emu.h"

using idroid::insn::Cpu;
using idroid::insn::emulate;
using idroid::insn::js_to_int32;
using idroid::insn::kNop;
using idroid::insn::kRet;
using idroid::insn::pac_rewrite;

static int g_failed;

#define CHECK(cond, ...)                         \
  do {                                           \
    if (!(cond)) {                               \
      std::printf("FAILED %s:%d: ", __FILE__, __LINE__); \
      std::printf(__VA_ARGS__);                  \
      std::printf("\n");                         \
      ++g_failed;                                \
    }                                            \
  } while (0)

// The same encodings as tools/fwprep/pac_test.go, from LLVM's assembler.
static void test_rewrite() {
  static const struct { const char* asm_; uint32_t in, want; } kCases[] = {
      {"pacia x1, x2", 0xDAC10041, kNop},          {"autib x30, sp", 0xDAC117FE, kNop},
      {"pacdzb x17", 0xDAC12FF1, kNop},            {"paciza, Rn != 31", 0xDAC1202E, 0},
      {"xpaci x22", 0xDAC143F6, kNop},             {"xpacd x23", 0xDAC147F7, kNop},
      {"pacga x0, x1, x2", 0x9AC23020, 0xCA020020}, {"pacga x0, x1, sp", 0x9ADF3020, 0},
      {"braa x16, x17", 0xD71F0A11, 0xD61F0200},   {"brabz x2", 0xD61F0C5F, 0xD61F0040},
      {"blraa x8, x9", 0xD73F0909, 0xD63F0100},    {"blrabz x13", 0xD63F0DBF, 0xD63F01A0},
      {"retaa", 0xD65F0BFF, kRet},                 {"retab", 0xD65F0FFF, kRet},
      {"braaz, Rm != 31", 0xD61F0A11, 0},          {"ldraa x0, [x1]", 0xF8200420, 0xF9400020},
      {"ldrab x2, [sp, #4088]", 0xF8BFF7E2, 0xF947FFE2},
      {"ldraa x3, [x4, #-256]", 0xF87E0483, 0xF8500083}, {"ldraa x3, [x4, #-264]", 0xF87DF483, 0},
      {"ldraa x5, [x6, #16]!", 0xF8202CC5, 0xF8410CC5},  {"ldrab x5, [x6, #-4096]!", 0xF8E00CC5, 0},
      {"pacibsp", 0xD503237F, 0},                  {"ret", kRet, 0},
      {"fjcvtzs w0, d1", 0x1E7E0020, 0},
  };
  for (const auto& c : kCases) {
    uint32_t got = pac_rewrite(c.in);
    CHECK(got == c.want, "pac_rewrite(%s, %#010x) = %#010x, want %#010x", c.asm_, c.in, got, c.want);
  }
}

static void test_js_to_int32() {
  static const struct { double v; int32_t want; bool exact; } kCases[] = {
      {1.0, 1, true},
      {-1.5, -1, false},
      {2147483647.0, 2147483647, true},
      {-2147483648.0, -2147483647 - 1, true},
      {2147483648.0, -2147483647 - 1, false},
      {4294967295.0, -1, false},
      {4294967301.0, 5, false},
      {-4294967301.0, -5, false},
      {0.5, 0, false},
      {-0.0, 0, false},
      {0.0, 0, true},
      {1e300, 0, false},
      {std::numeric_limits<double>::denorm_min(), 0, false},
      {std::numeric_limits<double>::infinity(), 0, false},
      {std::numeric_limits<double>::quiet_NaN(), 0, false},
      {9007199254740993.0, 0, false},  // 2^53 + 1 rounds to 2^53: low 32 bits 0
  };
  for (const auto& c : kCases) {
    bool exact;
    int32_t got = js_to_int32(c.v, &exact);
    CHECK(got == c.want && exact == c.exact, "js_to_int32(%g) = %d %d, want %d %d", c.v, got, exact, c.want, c.exact);
  }
}

#if defined(__aarch64__) && defined(__ARM_FEATURE_JCVT)
// The processor's own FJCVTZS, with its Z flag.
static int32_t hw_fjcvtzs(double v, bool* exact) {
  int32_t r;
  uint64_t nzcv;
  asm volatile("fjcvtzs %w0, %d2\n mrs %1, nzcv" : "=r"(r), "=r"(nzcv) : "w"(v) : "cc");
  *exact = (nzcv >> 30) & 1;
  return r;
}

static void test_against_processor() {
  std::mt19937_64 rng(1);
  int n = 0;
  for (int i = 0; i < 2000000; ++i) {
    double v;
    uint64_t bits = rng();
    if (i % 3 == 0) v = static_cast<double>(static_cast<int64_t>(bits)) / static_cast<double>(1 + (bits >> 50));
    else if (i % 3 == 1) v = static_cast<double>(static_cast<int32_t>(bits)) + ((bits >> 40) & 1 ? 0.5 : 0.0);
    else std::memcpy(&v, &bits, 8);  // any bit pattern: NaNs, infinities, denormals, huge
    bool e1, e2;
    int32_t a = js_to_int32(v, &e1), b = hw_fjcvtzs(v, &e2);
    if (a != b || e1 != e2) {
      if (++n <= 10) CHECK(false, "js_to_int32(%a) = %d %d, the processor's fjcvtzs %d %d", v, a, e1, b, e2);
    }
  }
  CHECK(n == 0, "%d values differ from the processor's fjcvtzs", n);
  std::printf("checked against the processor's FJCVTZS\n");
}
#endif

struct FakeCpu {
  uint64_t x[31] = {};
  uint64_t sp = 0, pc = 0x1000, pstate = 0;
  alignas(16) uint8_t v[32 * 16] = {};
  Cpu cpu() { return Cpu{x, &sp, &pc, &pstate, v}; }
};

static void test_emulate() {
  {  // braa x16, x17: to x16, as it is
    FakeCpu f;
    f.x[16] = 0x5000;
    f.x[17] = 0x1234;
    Cpu c = f.cpu();
    CHECK(emulate(0xD71F0A11, c) && f.pc == 0x5000 && f.x[30] == 0, "braa: pc %#" PRIx64, f.pc);
  }
  {  // blraa x30, x9: the target is read before the link is written
    FakeCpu f;
    f.x[30] = 0x6000;
    Cpu c = f.cpu();
    CHECK(emulate(0xD73F0BC9, c) && f.pc == 0x6000 && f.x[30] == 0x1004, "blraa x30: pc %#" PRIx64 " lr %#" PRIx64,
          f.pc, f.x[30]);
  }
  {  // retab
    FakeCpu f;
    f.x[30] = 0x7000;
    Cpu c = f.cpu();
    CHECK(emulate(0xD65F0FFF, c) && f.pc == 0x7000, "retab: pc %#" PRIx64, f.pc);
  }
  {  // autib x30, sp: nothing but the next instruction
    FakeCpu f;
    f.x[30] = 0x7000;
    Cpu c = f.cpu();
    CHECK(emulate(0xDAC117FE, c) && f.pc == 0x1004 && f.x[30] == 0x7000, "autib");
  }
  {  // pacga x0, x1, sp: EOR, as fwprep's rewrite of the other forms
    FakeCpu f;
    f.x[1] = 0xF0F0;
    f.sp = 0x0FF0;
    Cpu c = f.cpu();
    CHECK(emulate(0x9ADF3020, c) && f.x[0] == 0xFF00 && f.pc == 0x1004, "pacga sp: %#" PRIx64, f.x[0]);
  }
  alignas(8) uint64_t mem[1024];
  for (int i = 0; i < 1024; ++i) mem[i] = 0x1111111111111111ull * (i % 15) + i;
  {  // ldraa x3, [x4, #-264]: no stand-in
    FakeCpu f;
    f.x[4] = reinterpret_cast<uint64_t>(&mem[600]);
    Cpu c = f.cpu();
    CHECK(emulate(0xF87DF483, c) && f.x[3] == mem[600 - 33] && f.x[4] == reinterpret_cast<uint64_t>(&mem[600]),
          "ldraa -264");
  }
  {  // ldrab x5, [x6, #-4096]!: and the base moves
    FakeCpu f;
    f.x[6] = reinterpret_cast<uint64_t>(&mem[1000]);
    Cpu c = f.cpu();
    CHECK(emulate(0xF8E00CC5, c) && f.x[5] == mem[1000 - 512] && f.x[6] == reinterpret_cast<uint64_t>(&mem[488]),
          "ldrab -4096!");
  }
  {  // ldrab x2, [sp, #4088]
    FakeCpu f;
    f.sp = reinterpret_cast<uint64_t>(&mem[0]);
    Cpu c = f.cpu();
    CHECK(emulate(0xF8BFF7E2, c) && f.x[2] == mem[511], "ldrab sp");
  }
  {  // fjcvtzs w0, d1 and wzr, d31
    FakeCpu f;
    double d = -4294967301.0;
    std::memcpy(f.v + 16, &d, 8);
    f.x[0] = ~0ull;
    f.pstate = 0xF0000000;
    Cpu c = f.cpu();
    CHECK(emulate(0x1E7E0020, c) && f.x[0] == 0xFFFFFFFBu && f.pstate == 0, "fjcvtzs: %#" PRIx64 " nzcv %#" PRIx64,
          f.x[0], f.pstate);
    d = 7.0;
    std::memcpy(f.v + 31 * 16, &d, 8);
    CHECK(emulate(0x1E7E03FF, c) && f.pstate == 0x40000000 && f.pc == 0x1008, "fjcvtzs wzr: nzcv %#" PRIx64, f.pstate);
  }
  alignas(8) uint8_t bytes[64];
  for (int i = 0; i < 64; ++i) bytes[i] = static_cast<uint8_t>(0x80 + i);
  {  // ldapursb x7, [x8, #1]: sign-extended to 64 bits
    FakeCpu f;
    f.x[8] = reinterpret_cast<uint64_t>(&bytes[0]);
    Cpu c = f.cpu();
    CHECK(emulate(0x19801107, c) && f.x[7] == 0xFFFFFFFFFFFFFF81ull, "ldapursb: %#" PRIx64, f.x[7]);
  }
  {  // ldapursh w9, [x10]: to 32 bits, the upper half clear
    FakeCpu f;
    f.x[10] = reinterpret_cast<uint64_t>(&bytes[0]);
    f.x[9] = ~0ull;
    Cpu c = f.cpu();
    CHECK(emulate(0x59C00149, c) && f.x[9] == 0xFFFF8180u, "ldapursh: %#" PRIx64, f.x[9]);
  }
  {  // ldapur x0, [x1, #-3]
    FakeCpu f;
    f.x[1] = reinterpret_cast<uint64_t>(&bytes[11]);
    Cpu c = f.cpu();
    uint64_t want;
    std::memcpy(&want, &bytes[8], 8);
    CHECK(emulate(0xD95FD020, c) && f.x[0] == want, "ldapur: %#" PRIx64, f.x[0]);
  }
  {  // stlurh w17, [x18, #-2]
    FakeCpu f;
    f.x[18] = reinterpret_cast<uint64_t>(&bytes[34]);
    f.x[17] = 0xABCD1234;
    Cpu c = f.cpu();
    CHECK(emulate(0x591FE251, c) && bytes[32] == 0x34 && bytes[33] == 0x12 && bytes[34] == 0x80 + 34, "stlurh");
  }
  {  // not ours: left
    FakeCpu f;
    Cpu c = f.cpu();
    CHECK(!emulate(kRet, c) && !emulate(0xD503237F, c) && f.pc == 0x1000, "ret/pacibsp emulated");
  }
}

int main() {
  test_rewrite();
  test_js_to_int32();
#if defined(__aarch64__) && defined(__ARM_FEATURE_JCVT)
  test_against_processor();
#endif
  test_emulate();
  std::printf(g_failed ? "%d FAILED\n" : "done\n", g_failed);
  return g_failed != 0;
}
