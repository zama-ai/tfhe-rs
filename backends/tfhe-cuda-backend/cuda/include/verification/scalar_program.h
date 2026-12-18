#ifndef CUDA_VERIFICATION_SCALAR_PROGRAM_H
#define CUDA_VERIFICATION_SCALAR_PROGRAM_H

// Prints the value program of a replayed trace as a scalar program: one
// instruction per value, in the GPU instruction set of the zhc IR
// (GpuInstructionSet). The trace is vectorized (one record per kernel
// launch); this is the same computation, block by block:
//
//   value program op           scalar instruction
//   INPUT k, i                 %d = src_ld<k, i>        block i of input k
//   CONST c                    %d = cst_ct<c>           trivial ciphertext
//   ADD a, b                   %d = add_ct %a, %b
//   ADD_CONST a, c             %d = add_cst<c> %a
//   PACK a, k, b               %d = mac<k> %a, %b       a * k + b
//   LUT a, T                   %d = pbs<T> %a           keyswitch + PBS
//   2 LUTs, same input         %d, %e = pbs_2<T, U> %a  many-LUT PBS
//   END block i of output k    dst_st<k, i> %s
//
// Values are SSA: each %d is written once, so in-place records need no
// temporaries and copies (MEMCPY_BLOCKS) disappear. Tables come first, as
// `lut T<n> = [f(0), ..., f(2p-1)]` over Z_{2p}: entries p..2p-1 are the
// inputs with the padding bit set (negacyclic half). A many-LUT of more than 2
// functions has no instruction, so it becomes one pbs per function. Every
// instruction ends with the trace record it comes from, after ';'.
//
// Example, from add_and_propagate_single_carry (2_2, values in Z_32):
//   lut T0 = [0,0,0,0,1,1,1,1,0,2,4,6,...]
//   %1 = src_ld<0, 0>                       ; #4 BEGIN
//   %66 = add_ct %1, %33                    ; #44 ADDITION
//   %99, %100 = pbs_2<T0, T1> %98           ; #46 PROGRAMMABLE_BOOTSTRAP
//   %187 = pbs<T16> %99                     ; #51 PROGRAMMABLE_BOOTSTRAP
//   dst_st<0, 0> %330                       ; #73 END

#include "verification/interpreter.h"
#include <cstdio>
#include <string>

namespace verification {

namespace detail {

// `text`, padded to the comment column, then "; #<seq> <kind>".
inline void append_instruction(std::string &out, std::string const &text,
                               uint64_t seq, Kernel kernel) {
  constexpr size_t SCALAR_PROGRAM_COMMENT_COLUMN = 40;
  out += text;
  out.append(text.size() < SCALAR_PROGRAM_COMMENT_COLUMN
                 ? SCALAR_PROGRAM_COMMENT_COLUMN - text.size()
                 : 1,
             ' ');
  out += "; #" + std::to_string(seq) + " " + kernel_name(kernel) + "\n";
}

inline std::string slot(uint32_t s) { return "%" + std::to_string(s); }

} // namespace detail

/// @brief The scalar program of an analysed trace, as text.
inline std::string scalar_program(Interpreter const &interpreter) {
  using Code = Interpreter::Code;
  using detail::slot;
  auto const &op = interpreter.op();
  auto const &program = interpreter.program();
  auto const &sources = interpreter.sources();
  std::string out;

  // Header: the op, the value space and the shape of inputs and outputs.
  out += "; scalar program of " + op.label + " args=[";
  for (size_t i = 0; i < op.args.size(); i++)
    out += (i ? "," : "") + std::to_string(op.args[i]);
  out += "]\n; values in Z_" + std::to_string(op.space.modulus()) +
         ": p = " + std::to_string(op.space.p()) +
         " (message x carry) plus the padding bit\n; inputs:";
  for (auto size : op.input_sizes)
    out += " " + std::to_string(size);
  out += " block(s), outputs:";
  for (auto const &buf : interpreter.end_slots())
    out += " " + std::to_string(buf.size());
  out += " block(s)\n";

  auto const &tables = interpreter.tables();
  for (size_t t = 0; t < tables.size(); t++) {
    out += "lut T" + std::to_string(t) + " = [";
    for (size_t v = 0; v < tables[t].size(); v++)
      out += (v ? "," : "") + std::to_string(tables[t][v]);
    out += "]\n";
  }

  for (size_t i = 0; i < program.size(); i++) {
    auto const &o = program[i];
    auto const &src = sources[i];
    auto table = [](uint64_t k) { return "T" + std::to_string(k); };
    std::string text;
    switch (o.code) {
    case Code::CONST:
      text = slot(o.dst) + " = cst_ct<" + std::to_string(o.k) + ">";
      break;
    case Code::INPUT:
      text = slot(o.dst) + " = src_ld<" + std::to_string(o.a) + ", " +
             std::to_string(o.b) + ">";
      break;
    case Code::ADD:
      text = slot(o.dst) + " = add_ct " + slot(o.a) + ", " + slot(o.b);
      break;
    case Code::ADD_CONST:
      text =
          slot(o.dst) + " = add_cst<" + std::to_string(o.k) + "> " + slot(o.a);
      break;
    case Code::PACK:
      text = slot(o.dst) + " = mac<" + std::to_string(o.k) + "> " + slot(o.a) +
             ", " + slot(o.b);
      break;
    case Code::LUT:
      // The two LUT ops of a 2-function many-LUT read the same input: one
      // pbs_2 with two outputs.
      if (src.many_lut == 2 && i + 1 < program.size()) {
        auto const &second = program[i + 1];
        text = slot(o.dst) + ", " + slot(second.dst) + " = pbs_2<" +
               table(o.k) + ", " + table(second.k) + "> " + slot(o.a);
        i++;
        break;
      }
      text = slot(o.dst) + " = pbs<" + table(o.k) + "> " + slot(o.a);
      break;
    }
    detail::append_instruction(out, text, src.seq, src.kernel);
  }

  // Stores: the END record that names the outputs.
  uint64_t end_seq = 0;
  for (auto const &r : interpreter.records())
    if (r.kernel == Kernel::END)
      end_seq = r.seq;
  auto const &ends = interpreter.end_slots();
  for (size_t k = 0; k < ends.size(); k++)
    for (size_t b = 0; b < ends[k].size(); b++)
      detail::append_instruction(out,
                                 "dst_st<" + std::to_string(k) + ", " +
                                     std::to_string(b) + "> " +
                                     slot(ends[k][b]),
                                 end_seq, Kernel::END);
  return out;
}

} // namespace verification

#endif // CUDA_VERIFICATION_SCALAR_PROGRAM_H
