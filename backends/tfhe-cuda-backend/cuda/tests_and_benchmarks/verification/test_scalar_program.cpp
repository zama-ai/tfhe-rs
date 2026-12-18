// Checks the scalar program printer (verification/scalar_program.h) on a
// hand-written trace that uses every instruction. Plain C++: no GPU, no CUDA.
//
//   in0, in1 ──add──► tmp ──+[1,0]──► tmp ──many-LUT (v/4, v%4)──► out2
//   out2[0], out2[3] ──pack──► packed ──LUT (v%4)──► res[0]
//   out2[1] ──copy──► res[1]
#include "verification/scalar_program.h"
#include <algorithm>
#include <cstdio>
#include <iterator>
#include <sstream>
#include <string>
#include <vector>

using namespace verification;

namespace {

// Small accumulators: N = 32, 2 coefficients per box of Z_16, delta = 2^59.
// 0x9000: functions v / 4 and v % 4 on inputs < 8, the second at offset 16.
// 0xa000: v % 4 on inputs < 16.
const char *const TEST_TRACE[] = {
    "#0 BEGIN origin=begin label=test_op buf0=[0x1000,0x1100] "
    "buf1=[0x2000,0x2100] args=[0x4,0x4] "
    "meta_in=[0x1000:3/1,0x1100:3/1,0x2000:3/1,0x2100:3/1]",
    "#1 ALLOC origin=create_zero_radix_ciphertext_async buf0=[0x3000,0x3100] "
    "args=[0x3000,0x100,0x2]",
    "#2 ADDITION origin=host_addition buf0=[0x3000,0x3100] "
    "buf1=[0x1000,0x1100] buf2=[0x2000,0x2100]",
    "#3 SCALAR_ADDITION_INPLACE origin=host_scalar_addition_inplace "
    "buf0=[0x3000,0x3100] args=[0x1,0x0]",
    "#4 LUT_DEF origin=generate_many_lut_device_accumulator addr=0x9000 "
    "glwe=1 N=32 in=4x4 out=4x4 encoded=1 runs=[8*0x0,8*0x800000000000000,"
    "2*0x0,2*0x800000000000000,2*0x1000000000000000,2*0x1800000000000000,"
    "2*0x0,2*0x800000000000000,2*0x1000000000000000,2*0x1800000000000000]",
    "#5 ALLOC origin=create_zero_radix_ciphertext_async "
    "buf0=[0x4000,0x4100,0x4200,0x4300] args=[0x4000,0x100,0x4]",
    "#6 PROGRAMMABLE_BOOTSTRAP "
    "origin=integer_radix_apply_many_univariate_lookup_table "
    "buf0=[0x4000,0x4100,0x4200,0x4300] buf1=[0x3000,0x3100] idx0=[0x0,0x1] "
    "idx1=[0x0,0x1] idx2=[0x9000,0x9000] args=[0x2,0x2,0x10]",
    "#7 ALLOC origin=create_zero_radix_ciphertext_async buf0=[0x5000] "
    "args=[0x5000,0x100,0x1]",
    "#8 PACK_BIVARIATE_BLOCKS origin=pack_bivariate_blocks buf0=[0x5000] "
    "buf1=[0x4000] buf2=[0x4300] idx0=[0x0] idx1=[0x0] args=[0x4]",
    "#9 LUT_DEF origin=generate_device_accumulator_with_encoding addr=0xa000 "
    "glwe=1 N=32 in=4x4 out=4x4 encoded=1 runs=[2*0x0,2*0x800000000000000,"
    "2*0x1000000000000000,2*0x1800000000000000,2*0x0,2*0x800000000000000,"
    "2*0x1000000000000000,2*0x1800000000000000,2*0x0,2*0x800000000000000,"
    "2*0x1000000000000000,2*0x1800000000000000,2*0x0,2*0x800000000000000,"
    "2*0x1000000000000000,2*0x1800000000000000]",
    "#10 ALLOC origin=create_zero_radix_ciphertext_async "
    "buf0=[0x6000,0x6100] args=[0x6000,0x100,0x2]",
    "#11 PROGRAMMABLE_BOOTSTRAP "
    "origin=integer_radix_apply_univariate_lookup_table buf0=[0x6000,0x6100] "
    "buf1=[0x5000] idx0=[0x0] idx1=[0x0] idx2=[0xa000] args=[0x1,0x1,0x0]",
    "#12 MEMCPY_BLOCKS origin=copy_radix_ciphertext_slice_async "
    "buf0=[0x6100] buf1=[0x4100]",
    "#13 END origin=end label=test_op buf0=[0x6000,0x6100]",
};

// Tables over Z_32. Inputs 16..31 have the padding bit set and read the
// negated body (negacyclic); T1 is read 16 coefficients further than T0.
// Comment columns are compared modulo whitespace.
const char *const TEST_EXPECTED[] = {
    "; scalar program of test_op args=[]",
    "; values in Z_32: p = 16 (message x carry) plus the padding bit",
    "; inputs: 2 2 block(s), outputs: 2 block(s)",
    "lut T0 = [0,0,0,0,1,1,1,1,0,1,2,3,0,1,2,3,"
    "0,0,0,0,31,31,31,31,0,31,30,29,0,31,30,29]",
    "lut T1 = [0,1,2,3,0,1,2,3,0,0,0,0,31,31,31,31,"
    "0,31,30,29,0,31,30,29,0,0,0,0,1,1,1,1]",
    "lut T2 = [0,1,2,3,0,1,2,3,0,1,2,3,0,1,2,3,"
    "0,31,30,29,0,31,30,29,0,31,30,29,0,31,30,29]",
    "%0 = src_ld<0, 0> ; #0 BEGIN",
    "%1 = src_ld<0, 1> ; #0 BEGIN",
    "%2 = src_ld<1, 0> ; #0 BEGIN",
    "%3 = src_ld<1, 1> ; #0 BEGIN",
    "%4 = cst_ct<0> ; #1 ALLOC",
    "%5 = add_ct %0, %2 ; #2 ADDITION",
    "%6 = add_ct %1, %3 ; #2 ADDITION",
    "%7 = add_cst<1> %5 ; #3 SCALAR_ADDITION_INPLACE",
    "%8 = add_cst<0> %6 ; #3 SCALAR_ADDITION_INPLACE",
    "%9, %10 = pbs_2<T0, T1> %7 ; #6 PROGRAMMABLE_BOOTSTRAP",
    "%11, %12 = pbs_2<T0, T1> %8 ; #6 PROGRAMMABLE_BOOTSTRAP",
    "%13 = mac<4> %9, %12 ; #8 PACK_BIVARIATE_BLOCKS",
    "%14 = pbs<T2> %13 ; #11 PROGRAMMABLE_BOOTSTRAP",
    "dst_st<0, 0> %14 ; #13 END",
    "dst_st<0, 1> %11 ; #13 END",
};

// Lines of `text` with runs of spaces collapsed.
std::vector<std::string> normalized_lines(std::string const &text) {
  std::vector<std::string> lines;
  std::istringstream in(text);
  for (std::string line; std::getline(in, line);) {
    std::string out;
    for (char c : line)
      if (c != ' ' || (!out.empty() && out.back() != ' '))
        out += c;
    lines.push_back(out);
  }
  return lines;
}

} // namespace

int main() {
  std::vector<TraceRecord> records;
  for (auto const *line : TEST_TRACE)
    records.push_back(parse_record(line));
  Interpreter interpreter(std::move(records));

  bool ok = interpreter.findings().size() == 0;
  if (!ok)
    std::printf("the test trace has findings\n");

  // Inputs [3,2] and [3,1]: tmp = [7,3], out2 = [1,0,3,3], packed = 1*4+3.
  auto execution = interpreter.new_execution();
  auto const &out = interpreter.run({{3, 2}, {3, 1}}, execution);
  if (out != std::vector<std::vector<uint64_t>>{{3, 0}}) {
    std::printf("the test trace computes a wrong result\n");
    ok = false;
  }

  auto got = normalized_lines(scalar_program(interpreter));
  std::vector<std::string> expected(std::begin(TEST_EXPECTED), std::end(TEST_EXPECTED));
  for (size_t i = 0; i < std::max(got.size(), expected.size()); i++) {
    auto const &g = i < got.size() ? got[i] : std::string("(missing)");
    auto const &e = i < expected.size() ? expected[i] : std::string("(none)");
    if (g != e) {
      std::printf("line %zu:\n  got      %s\n  expected %s\n", i + 1, g.c_str(),
                  e.c_str());
      ok = false;
    }
  }
  std::printf("scalar_program  %s\n", ok ? "PASS" : "FAIL");
  return ok ? 0 : 1;
}
