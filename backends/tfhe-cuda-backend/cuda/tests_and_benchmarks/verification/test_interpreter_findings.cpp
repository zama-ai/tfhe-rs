// Checks that the verification interpreter reports every kind of problem it
// looks for. Each test hand-writes the trace of a tiny op with one planted bug
// and checks what the interpreter makes of it. Plain C++: no GPU, no CUDA.
//
//   hand-written trace ──► Interpreter ──► findings, replayed outputs
//                                              │
//                                  expected finding kinds, reference result
//
// One test per finding kind, plus a wrong result (an algorithm bug that the
// metadata does not show) and a clean op, which must report nothing.
#include "verification/interpreter.h"
#include <cstdio>
#include <functional>
#include <set>
#include <unordered_map>
#include <vector>

using namespace verification;

namespace {

// 2_2 parameters: a block lives in Z_32 (p = 16, plus the padding bit) and a
// PBS input may have a noise level of at most 5.
constexpr uint64_t TEST_MESSAGE_MODULUS = 4;
constexpr uint64_t TEST_CARRY_MODULUS = 4;
const plain::Space TEST_SPACE{TEST_MESSAGE_MODULUS, TEST_CARRY_MODULUS};
// Small accumulators: 2 coefficients per LUT box.
constexpr uint32_t TEST_POLYNOMIAL_SIZE = 32;
// Made-up device addresses; only their distinctness matters.
constexpr uint64_t TEST_BLOCK_BYTES = 0x100;

using Function = std::function<uint64_t(uint64_t)>;
const Function TEST_MESSAGE_LUT = [](uint64_t v) { return v % TEST_MESSAGE_MODULUS; };

// ---------------------------------------------------------------------------
// Trace builder
// ---------------------------------------------------------------------------

// Writes records the way the recorder (trace.h) does. Each record claims one
// degree / noise level for every block it writes; the builder keeps the latest
// claim of each block to fill the meta_in of PBS and END records.
class TraceBuilder {
public:
  std::vector<TraceRecord> records;

  // ALLOC + BEGIN of the op input, every block claiming degree / noise.
  BlockArray begin(size_t num_blocks, uint64_t degree, uint64_t noise) {
    auto in = alloc(num_blocks);
    auto &r = push(Kernel::BEGIN, "begin");
    r.label = "test_op";
    r.args = {TEST_MESSAGE_MODULUS, TEST_CARRY_MODULUS};
    r.buffers = {in};
    r.meta_in = claim(in, degree, noise);
    return in;
  }

  void end(BlockArray const &out) {
    auto &r = push(Kernel::END, "end");
    r.label = "test_op";
    r.buffers = {out};
    r.meta_in = claims_of(out);
  }

  // A recorded allocation: trivial zeros claiming 0 / 0.
  BlockArray alloc(size_t num_blocks) {
    auto blocks = unrecorded(num_blocks);
    auto &r = push(Kernel::ALLOC, "create_zero_radix_ciphertext_async");
    r.buffers = {blocks};
    r.args = {blocks[0], TEST_BLOCK_BYTES, num_blocks};
    r.meta_out = claim(blocks, 0, 0);
    return blocks;
  }

  // Fresh addresses that no record allocates (a leaf without a hook).
  BlockArray unrecorded(size_t num_blocks) {
    BlockArray blocks;
    for (size_t i = 0; i < num_blocks; i++, next_address_ += TEST_BLOCK_BYTES)
      blocks.push_back(next_address_);
    return blocks;
  }

  void release(BlockArray const &blocks) {
    auto &r = push(Kernel::FREE, "release_radix_ciphertext_async");
    r.args = {blocks.at(0)};
  }

  // out[i] = a[i] + b[i]
  void add(BlockArray const &out, BlockArray const &a, BlockArray const &b,
           uint64_t degree, uint64_t noise) {
    auto &r = push(Kernel::ADDITION, "host_addition");
    r.buffers = {out, a, b};
    r.meta_out = claim(out, degree, noise);
  }

  // buf[i] += scalar
  void scalar_add(BlockArray const &buf, uint64_t scalar, uint64_t degree,
                  uint64_t noise) {
    auto &r =
        push(Kernel::SCALAR_ADDITION_INPLACE, "host_scalar_addition_inplace");
    r.buffers = {buf};
    r.args.assign(buf.size(), scalar);
    r.meta_out = claim(buf, degree, noise);
  }

  // LUT_DEF of f on a 2_2 block, returns the accumulator address. Box v holds
  // f(v) * delta, which is what a noiseless PBS reads for the value v.
  uint64_t lut(Function const &f, bool encoded = true) {
    auto &r = push(Kernel::LUT_DEF, "generate_device_accumulator");
    auto &l = r.lut;
    l.address = unrecorded(1)[0];
    l.glwe_dimension = 1;
    l.polynomial_size = TEST_POLYNOMIAL_SIZE;
    l.input_message_modulus = l.output_message_modulus = TEST_MESSAGE_MODULUS;
    l.input_carry_modulus = l.output_carry_modulus = TEST_CARRY_MODULUS;
    l.encoded = encoded;
    uint32_t box_size = TEST_POLYNOMIAL_SIZE / TEST_SPACE.p();
    for (uint64_t v = 0; v < TEST_SPACE.p(); v++)
      l.body_runs.emplace_back(box_size, f(v) * TEST_SPACE.delta());
    return l.address;
  }

  // out[i] = PBS(in[i]) with the accumulator at lut_address.
  void pbs(BlockArray const &out, BlockArray const &in, uint64_t lut_address,
           uint64_t degree, uint64_t noise) {
    auto &r = push(Kernel::PROGRAMMABLE_BOOTSTRAP,
                   "integer_radix_apply_univariate_lookup_table");
    uint64_t n = in.size();
    std::vector<uint64_t> identity(n);
    for (uint64_t i = 0; i < n; i++)
      identity[i] = i;
    r.buffers = {out, in};
    r.indexes = {identity, identity, std::vector<uint64_t>(n, lut_address)};
    r.args = {n, /*num_many_lut=*/1, /*lut_stride=*/0};
    r.meta_in = claims_of(in);
    r.meta_out = claim(out, degree, noise);
  }

private:
  TraceRecord &push(Kernel kernel, const char *origin) {
    TraceRecord r;
    r.seq = records.size();
    r.kernel = kernel;
    r.origin = origin;
    records.push_back(std::move(r));
    return records.back();
  }

  std::vector<MetaEntry> claim(BlockArray const &blocks, uint64_t degree,
                               uint64_t noise) {
    for (auto b : blocks)
      claims_[b] = {b, degree, noise};
    return claims_of(blocks);
  }

  std::vector<MetaEntry> claims_of(BlockArray const &blocks) const {
    std::vector<MetaEntry> out;
    for (auto b : blocks)
      out.push_back(claims_.at(b));
    return out;
  }

  uint64_t next_address_ = 0x10000;
  std::unordered_map<uint64_t, MetaEntry> claims_;
};

// ---------------------------------------------------------------------------
// Checks
// ---------------------------------------------------------------------------

// The finding kinds must be exactly `expected`; prints both on a mismatch.
bool expect_findings(Interpreter const &interp,
                     std::set<FindingKind> const &expected) {
  auto findings = interp.findings().list();
  std::set<FindingKind> got;
  for (auto const &f : findings)
    got.insert(f.kind);
  if (got == expected)
    return true;
  std::fprintf(stderr, "  expected:");
  for (auto kind : expected)
    std::fprintf(stderr, " %s", finding_name(kind));
  std::fprintf(stderr, "\n  got:");
  for (auto const &f : findings)
    std::fprintf(stderr, " %s (#%llu %s)", finding_name(f.kind),
                 (unsigned long long)f.seq, f.block.c_str());
  std::fprintf(stderr, "\n");
  return false;
}

// Replays a 2-block op on every input of degree <= 3 (16 inputs) and counts
// the output blocks that differ from reference(input block).
size_t count_wrong_outputs(Interpreter const &interp,
                           Function const &reference) {
  auto e = interp.new_execution();
  size_t wrong = 0;
  for (uint64_t x0 = 0; x0 <= 3; x0++)
    for (uint64_t x1 = 0; x1 <= 3; x1++) {
      auto const &out = interp.run({{x0, x1}}, e);
      wrong += out[0][0] != reference(x0);
      wrong += out[0][1] != reference(x1);
    }
  return wrong;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

// Op of the result tests: out = (2 * in + 1) mod 4 on each block, i.e. double,
// add 1, then extract the message with `extract`.
std::vector<TraceRecord> double_plus_one(Function const &extract) {
  TraceBuilder t;
  auto in = t.begin(2, 3, 1);
  auto tmp = t.alloc(2);
  t.add(tmp, in, in, 6, 2);
  t.scalar_add(tmp, 1, 7, 2);
  auto lut = t.lut(extract);
  auto out = t.alloc(2);
  t.pbs(out, tmp, lut, 3, 1);
  t.end(out);
  t.release(tmp);
  return t.records;
}

const Function TEST_DOUBLE_PLUS_ONE_LUT = [](uint64_t x) { return (2 * x + 1) % 4; };

// Correct op and metadata: no finding, every output right.
bool test_clean() {
  Interpreter interp(double_plus_one(TEST_MESSAGE_LUT));
  return expect_findings(interp, {}) &&
         count_wrong_outputs(interp, TEST_DOUBLE_PLUS_ONE_LUT) == 0;
}

// Bug: the LUT extracts the carry (v / 4) instead of the message. Every claim
// is still sound, so only the replayed outputs show it.
bool test_wrong_result() {
  Interpreter interp(
      double_plus_one([](uint64_t v) { return v / TEST_MESSAGE_MODULUS; }));
  return expect_findings(interp, {}) &&
         count_wrong_outputs(interp, TEST_DOUBLE_PLUS_ONE_LUT) > 0;
}

// Bug: a scalar add that never touches the degree (claims 3, reaches 5).
bool test_stale_claim() {
  TraceBuilder t;
  auto in = t.begin(2, 3, 1);
  t.scalar_add(in, 2, 3, 1);
  t.end(in);
  return expect_findings(Interpreter(t.records), {FindingKind::STALE_CLAIM});
}

// Bug: an addition claiming the larger input degree, not the sum (3, not 6).
bool test_degree_claim() {
  TraceBuilder t;
  auto in = t.begin(2, 3, 1);
  auto out = t.alloc(2);
  t.add(out, in, in, 3, 2);
  t.end(out);
  return expect_findings(Interpreter(t.records), {FindingKind::DEGREE_CLAIM});
}

// Bug: an addition that sums the degrees but not the noise levels (1, not 2).
bool test_noise_claim() {
  TraceBuilder t;
  auto in = t.begin(2, 3, 1);
  auto out = t.alloc(2);
  t.add(out, in, in, 6, 1);
  t.end(out);
  return expect_findings(Interpreter(t.records), {FindingKind::NOISE_CLAIM});
}

// Bug: too many additions before a PBS, whose input reaches noise 8 > 5. The
// claims are honest, the noise itself is too high.
bool test_noise_limit() {
  TraceBuilder t;
  auto in = t.begin(2, 1, 1);
  auto acc = t.alloc(2);
  t.add(acc, in, in, 2, 2);
  t.add(acc, acc, acc, 4, 4);
  t.add(acc, acc, acc, 8, 8);
  auto lut = t.lut(TEST_MESSAGE_LUT);
  auto out = t.alloc(2);
  t.pbs(out, acc, lut, 3, 1);
  t.end(out);
  return expect_findings(Interpreter(t.records), {FindingKind::NOISE_LIMIT});
}

// A PBS input that reaches 15 + 15 = 30 >= 16 uses the padding bit
// (information: the group carry LUTs do it on purpose). The LUT returns 0
// everywhere, so its output claim holds whatever the input.
bool test_padding_input() {
  TraceBuilder t;
  auto in = t.begin(2, 15, 1);
  auto acc = t.alloc(2);
  t.add(acc, in, in, 30, 2);
  auto lut = t.lut([](uint64_t) { return uint64_t(0); });
  auto out = t.alloc(2);
  t.pbs(out, acc, lut, 0, 1);
  t.end(out);
  return expect_findings(Interpreter(t.records), {FindingKind::PADDING_INPUT});
}

// Bug: reads a buffer that no record wrote, i.e. a leaf without a hook.
bool test_read_absent_block() {
  TraceBuilder t;
  auto in = t.begin(2, 3, 1);
  auto unhooked = t.unrecorded(2);
  auto out = t.alloc(2);
  t.add(out, in, unhooked, 6, 2);
  t.end(out);
  return expect_findings(Interpreter(t.records),
                         {FindingKind::READ_ABSENT_BLOCK});
}

// Bug: reads a buffer after releasing it.
bool test_read_dead_block() {
  TraceBuilder t;
  auto in = t.begin(2, 3, 1);
  auto tmp = t.alloc(2);
  t.add(tmp, in, in, 6, 2);
  t.release(tmp);
  auto out = t.alloc(2);
  t.add(out, tmp, in, 9, 3);
  t.end(out);
  return expect_findings(Interpreter(t.records),
                         {FindingKind::READ_DEAD_BLOCK});
}

// Bug: a PBS on an accumulator that no LUT_DEF recorded (LUT generated
// without a hook).
bool test_unknown_lut() {
  TraceBuilder t;
  auto in = t.begin(2, 3, 1);
  auto out = t.alloc(2);
  t.pbs(out, in, t.unrecorded(1)[0], 3, 1);
  t.end(out);
  return expect_findings(Interpreter(t.records), {FindingKind::UNKNOWN_LUT});
}

// A PBS on a LUT recorded without encoding, as
// generate_device_accumulator_no_encoding writes it: the interpreter has no
// plaintext twin for it yet.
bool test_no_twin() {
  TraceBuilder t;
  auto in = t.begin(2, 3, 1);
  auto lut = t.lut(TEST_MESSAGE_LUT, /*encoded=*/false);
  auto out = t.alloc(2);
  t.pbs(out, in, lut, 3, 1);
  t.end(out);
  return expect_findings(Interpreter(t.records), {FindingKind::NO_TWIN});
}

} // namespace

int main() {
  struct Test {
    const char *name;
    bool (*run)();
  };
  const Test tests[] = {
      {"clean", test_clean},
      {"wrong_result", test_wrong_result},
      {"stale_claim", test_stale_claim},
      {"degree_claim", test_degree_claim},
      {"noise_claim", test_noise_claim},
      {"noise_limit", test_noise_limit},
      {"padding_input", test_padding_input},
      {"read_absent_block", test_read_absent_block},
      {"read_dead_block", test_read_dead_block},
      {"unknown_lut", test_unknown_lut},
      {"no_twin", test_no_twin},
  };
  int failed = 0;
  for (auto const &test : tests) {
    bool ok = test.run();
    std::printf("%-18s %s\n", test.name, ok ? "PASS" : "FAIL");
    failed += !ok;
  }
  std::printf("%d of %zu tests failed\n", failed,
              sizeof(tests) / sizeof(*tests));
  return failed != 0;
}
