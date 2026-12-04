#include "curve.h"
#include "device.h"
#include "fp.h"
#include "fp2.h"
#include "fp2_helpers.h" // Include test-only batch operations and kernels
#include "fp_helpers.h"
#include <chrono>
#include <cstdint>
#include <cstring>
#include <cuda_runtime.h>
#include <gtest/gtest.h>
#include <iostream>
#include <memory>
#include <random>
#include <vector>

// Test-only GPU helper functions are compiled separately
// Forward declarations
void fp2_add_gpu(Fp2 *result, const Fp2 *a, const Fp2 *b);
void fp2_sub_gpu(Fp2 *result, const Fp2 *a, const Fp2 *b);
void fp2_mul_gpu(Fp2 *result, const Fp2 *a, const Fp2 *b);
void fp2_neg_gpu(Fp2 *result, const Fp2 *a);
void fp2_conjugate_gpu(Fp2 *result, const Fp2 *a);
void fp2_square_gpu(Fp2 *result, const Fp2 *a);
void fp2_inv_gpu(Fp2 *result, const Fp2 *a);
void fp2_div_gpu(Fp2 *result, const Fp2 *a, const Fp2 *b);
void fp2_mul_by_i_gpu(Fp2 *result, const Fp2 *a);
void fp2_frobenius_gpu(Fp2 *result, const Fp2 *a);
ComparisonType fp2_cmp_gpu(const Fp2 *a, const Fp2 *b);
bool fp2_is_zero_gpu(const Fp2 *a);
bool fp2_is_one_gpu(const Fp2 *a);
void fp2_copy_gpu(Fp2 *result, const Fp2 *a);
void fp2_cmov_gpu(Fp2 *result, const Fp2 *src, uint64_t condition);

// ============================================================================
// Test Utilities
// ============================================================================

namespace test_utils_fp2 {

// Helper to create Fp2 from small integers
Fp2 make_fp2_simple(uint64_t c0_val, uint64_t c1_val) {
  Fp2 result;
  fp_zero(result.c0);
  fp_zero(result.c1);
  result.c0.limb[0] = c0_val;
  result.c1.limb[0] = c1_val;
  return result;
}

// Generate a random Fp2 value
Fp2 random_fp2(std::mt19937_64 &rng) {
  Fp2 result;
  const Fp &p = fp_modulus();

  // Generate random Fp values for c0 and c1
  // Note: For 64-bit limbs, rng() returns uint64_t which fits
  // For 32-bit limbs, we truncate which is fine for randomness
  for (int i = 0; i < FP_LIMBS; i++) {
    result.c0.limb[i] = static_cast<UNSIGNED_LIMB>(rng());
    result.c1.limb[i] = static_cast<UNSIGNED_LIMB>(rng());
  }

  // Reduce if needed
  if (fp_cmp(result.c0, p) != ComparisonType::Less) {
    while (fp_cmp(result.c0, p) != ComparisonType::Less) {
      Fp reduced;
      fp_sub_raw(reduced, result.c0, p);
      fp_copy(result.c0, reduced);
    }
  }
  if (fp_cmp(result.c1, p) != ComparisonType::Less) {
    while (fp_cmp(result.c1, p) != ComparisonType::Less) {
      Fp reduced;
      fp_sub_raw(reduced, result.c1, p);
      fp_copy(result.c1, reduced);
    }
  }

  // Note: Random values are in normal form
  return result;
}

// Returns k * G2 generator in normal form, computed with the host code
G2Affine g2_generator_multiple(uint32_t k) {
  G2Affine generator = g2_generator();
  point_to_montgomery_inplace(generator);
  G2Projective generator_proj;
  affine_to_projective(generator_proj, generator);
  Scalar scalar;
  memset(&scalar, 0, sizeof(scalar));
  scalar.limb[0] = k;
  G2Projective result = scalar * generator_proj;
  normalize_from_montgomery_g2(result);
  return {result.X, result.Y, false};
}

} // namespace test_utils_fp2

// ============================================================================
// Test Fixtures
// ============================================================================

// Base fixture for all Fp2 arithmetic tests
class Fp2ArithmeticTest : public ::testing::Test {
protected:
  static cudaStream_t stream;
  static uint32_t gpu_index;

  static void SetUpTestSuite() {
    // Use GPU 0 by default
    gpu_index = 0;
    if (!cuda_is_available()) {
      return;
    }
    cuda_set_device(gpu_index);

    // Create a CUDA stream
    stream = cuda_create_stream(gpu_index);
    PANIC_IF_FALSE(stream != nullptr, "Failed to create CUDA stream");
  }

  static void TearDownTestSuite() {
    if (stream != nullptr) {
      cuda_destroy_stream(stream, gpu_index);
      stream = nullptr;
    }
  }

  // Common test values
  Fp2 zero, one, i_unit; // 0, 1, i

  void SetUp() override {
    if (stream == nullptr) {
      GTEST_SKIP() << "CUDA not available";
    }
    fp2_zero(zero);
    fp2_one(one);
    fp2_zero(i_unit);
    fp_one(i_unit.c1); // i = 0 + 1*i
  }
};

// Static member definitions
cudaStream_t Fp2ArithmeticTest::stream = nullptr;
uint32_t Fp2ArithmeticTest::gpu_index = 0;

// Fixture for property-based tests with random number generator
class Fp2PropertyTest : public Fp2ArithmeticTest {
protected:
  std::mt19937_64 rng;

  void SetUp() override {
    Fp2ArithmeticTest::SetUp();
    rng.seed(42); // Fixed seed for reproducibility
  }

  Fp2 random_value() { return test_utils_fp2::random_fp2(rng); }
};

// Fixture for CUDA kernel tests
class Fp2CudaKernelTest : public Fp2ArithmeticTest {
protected:
  std::mt19937_64 rng;

  void SetUp() override {
    Fp2ArithmeticTest::SetUp();
    rng.seed(42); // Fixed seed for reproducibility
  }
};

// ============================================================================
// Basic Operation Tests
// ============================================================================

// Test basic addition (on GPU)
TEST_F(Fp2ArithmeticTest, Addition) {

  Fp2 a, b, c, c_cpu;

  // Test: (1 + 0*i) + (1 + 0*i) = (2 + 0*i)
  fp2_one(a);
  fp2_one(b);

  // Test on GPU
  fp2_add_gpu(&c, &a, &b);
  cuda_synchronize_device(gpu_index);

  // Also test on CPU for comparison
  c_cpu = a + b;

  // Expected: (2 + 0*i)
  EXPECT_EQ(c.c0.limb[0], 2);
  EXPECT_TRUE(fp_is_zero(c.c1));
  // Verify GPU result matches CPU result
  EXPECT_TRUE(c == c_cpu) << "GPU result should match CPU result";
}

// Test subtraction (on GPU)
TEST_F(Fp2ArithmeticTest, Subtraction) {

  Fp2 a, b, c, a_cpu;

  // Test: (2 + 0*i) - (1 + 0*i) = (1 + 0*i)
  fp2_one(b);
  fp2_zero(c);
  c.c0.limb[0] = 2;

  // Test on GPU
  fp2_sub_gpu(&a, &c, &b);
  cuda_synchronize_device(gpu_index);

  // Also test on CPU for comparison
  a_cpu = c - b;

  EXPECT_TRUE(fp2_is_one(a));
  // Verify GPU result matches CPU result
  EXPECT_TRUE(a == a_cpu) << "GPU result should match CPU result";
}

// Test multiplication (on GPU)
TEST_F(Fp2ArithmeticTest, Multiplication) {

  Fp2 a, b, result, expected, result_cpu;

  // Test: (1 + 1*i) * (1 + 1*i) = (0 + 2*i)
  // (1 + i) * (1 + i) = 1 + 2i + i^2 = 1 + 2i - 1 = 2i
  a = test_utils_fp2::make_fp2_simple(1, 1);
  b = test_utils_fp2::make_fp2_simple(1, 1);

  // Test on GPU
  fp2_mul_gpu(&result, &a, &b);
  cuda_synchronize_device(gpu_index);

  // Also test on CPU for comparison
  result_cpu = a * b;

  // Expected: (0 + 2*i)
  fp2_zero(expected);
  expected.c1.limb[0] = 2;

  EXPECT_TRUE(fp_is_zero(result.c0));
  EXPECT_EQ(result.c1.limb[0], 2);
  // Verify GPU result matches CPU result
  EXPECT_TRUE(result == result_cpu) << "GPU result should match CPU result";
}

// Test i * i = -1 (on GPU)
TEST_F(Fp2ArithmeticTest, I_Squared) {

  Fp2 i_val, result, expected, result_cpu;

  // i = 0 + 1*i
  fp2_zero(i_val);
  fp_one(i_val.c1);

  // i * i = -1 (on GPU)
  fp2_mul_gpu(&result, &i_val, &i_val);
  cuda_synchronize_device(gpu_index);

  // Also test on CPU for comparison
  result_cpu = i_val * i_val;

  // Expected: -1 = (p-1) + 0*i
  fp2_one(expected);
  expected.c0 = -expected.c0;

  EXPECT_TRUE(result.c0 == expected.c0);
  EXPECT_TRUE(fp_is_zero(result.c1));
  // Verify GPU result matches CPU result
  EXPECT_TRUE(result == result_cpu) << "GPU result should match CPU result";
}

// Test negation (on GPU)
TEST_F(Fp2ArithmeticTest, Negation) {

  Fp2 a, neg_a, result, neg_a_cpu, result_cpu;

  a = test_utils_fp2::make_fp2_simple(5, 3);

  // Test on GPU
  fp2_neg_gpu(&neg_a, &a);
  cuda_synchronize_device(gpu_index);

  fp2_add_gpu(&result, &a, &neg_a);
  cuda_synchronize_device(gpu_index);

  // Also test on CPU for comparison
  neg_a_cpu = -a;
  result_cpu = a + neg_a_cpu;

  EXPECT_TRUE(fp2_is_zero(result));
  // Verify GPU result matches CPU result
  EXPECT_TRUE(result == result_cpu) << "GPU result should match CPU result";
}

// Test conjugation (on GPU)
TEST_F(Fp2ArithmeticTest, Conjugation) {

  Fp2 a, conj, result, conj_cpu, result_cpu;

  a = test_utils_fp2::make_fp2_simple(5, 3);

  // Test on GPU
  fp2_conjugate_gpu(&conj, &a);
  cuda_synchronize_device(gpu_index);

  fp2_mul_gpu(&result, &a, &conj);
  cuda_synchronize_device(gpu_index);

  // Also test on CPU for comparison
  fp2_conjugate(conj_cpu, a);
  result_cpu = a * conj_cpu;

  // conj should be (5 - 3*i)
  EXPECT_EQ(a.c0.limb[0], conj.c0.limb[0]);
  Fp neg_c1 = -a.c1;
  EXPECT_TRUE(conj.c1 == neg_c1);

  // a * conj should be real (norm)
  EXPECT_TRUE(fp_is_zero(result.c1));
  // Verify GPU result matches CPU result
  EXPECT_TRUE(conj == conj_cpu) << "GPU conjugation should match CPU result";
  EXPECT_TRUE(result == result_cpu)
      << "GPU multiplication result should match CPU result";
}

// Test squaring (on GPU)
TEST_F(Fp2ArithmeticTest, Squaring) {

  Fp2 a, square, square_cpu;

  // Test: (1 + 1*i)^2 = 2*i
  a = test_utils_fp2::make_fp2_simple(1, 1);

  // Test on GPU
  fp2_square_gpu(&square, &a);
  cuda_synchronize_device(gpu_index);

  // Also test on CPU for comparison
  fp2_square(square_cpu, a);

  // Expected: (0 + 2*i)
  EXPECT_TRUE(fp_is_zero(square.c0));
  EXPECT_EQ(square.c1.limb[0], 2);
  // Verify GPU result matches CPU result
  EXPECT_EQ(fp2_cmp(square, square_cpu), ComparisonType::Equal)
      << "GPU result should match CPU result";
}

// Test zero and one (on GPU)
TEST_F(Fp2ArithmeticTest, ZeroAndOne) {

  Fp2 zero_val, one_val;

  fp2_zero(zero_val);
  fp2_one(one_val);

  // Test on GPU
  EXPECT_TRUE(fp2_is_zero_gpu(&zero_val));
  cuda_synchronize_device(gpu_index);

  EXPECT_FALSE(fp2_is_zero_gpu(&one_val));
  cuda_synchronize_device(gpu_index);

  EXPECT_TRUE(fp2_is_one_gpu(&one_val));
  cuda_synchronize_device(gpu_index);

  EXPECT_FALSE(fp2_is_one_gpu(&zero_val));
  cuda_synchronize_device(gpu_index);
}

// Test copy (on GPU)
TEST_F(Fp2ArithmeticTest, Copy) {

  Fp2 a, b, b_cpu;

  a = test_utils_fp2::make_fp2_simple(42, 123);

  // Test on GPU
  fp2_copy_gpu(&b, &a);
  cuda_synchronize_device(gpu_index);

  // Also test on CPU for comparison
  fp2_copy(b_cpu, a);

  EXPECT_EQ(fp_cmp(a.c0, b.c0), ComparisonType::Equal);
  EXPECT_EQ(fp_cmp(a.c1, b.c1), ComparisonType::Equal);
  // Verify GPU result matches CPU result
  EXPECT_EQ(fp2_cmp(b, b_cpu), ComparisonType::Equal)
      << "GPU result should match CPU result";
}

// Test conditional move (on GPU)
TEST_F(Fp2ArithmeticTest, ConditionalMove) {

  Fp2 a, b, result, result_cpu;

  a = test_utils_fp2::make_fp2_simple(10, 20);
  b = test_utils_fp2::make_fp2_simple(30, 40);

  // Test move when condition is true (1) (on GPU)
  fp2_copy_gpu(&result, &a);
  cuda_synchronize_device(gpu_index);
  fp2_cmov_gpu(&result, &b, 1);
  cuda_synchronize_device(gpu_index);

  // Also test on CPU for comparison
  fp2_copy(result_cpu, a);
  fp2_cmov(result_cpu, b, 1);

  EXPECT_EQ(fp_cmp(result.c0, b.c0), ComparisonType::Equal);
  EXPECT_EQ(fp_cmp(result.c1, b.c1), ComparisonType::Equal);
  // Verify GPU result matches CPU result
  EXPECT_EQ(fp2_cmp(result, result_cpu), ComparisonType::Equal)
      << "GPU result should match CPU result";

  // Test no move when condition is false (0) (on GPU)
  fp2_copy_gpu(&result, &a);
  cuda_synchronize_device(gpu_index);
  fp2_cmov_gpu(&result, &b, 0);
  cuda_synchronize_device(gpu_index);

  // Also test on CPU for comparison
  fp2_copy(result_cpu, a);
  fp2_cmov(result_cpu, b, 0);

  EXPECT_EQ(fp_cmp(result.c0, a.c0), ComparisonType::Equal);
  EXPECT_EQ(fp_cmp(result.c1, a.c1), ComparisonType::Equal);
  // Verify GPU result matches CPU result
  EXPECT_EQ(fp2_cmp(result, result_cpu), ComparisonType::Equal)
      << "GPU result should match CPU result";
}

// Test multiplication by zero (on GPU)
TEST_F(Fp2ArithmeticTest, MultiplicationByZero) {

  Fp2 a, zero_val, result, result_cpu;

  fp2_zero(zero_val);
  a = test_utils_fp2::make_fp2_simple(5, 3);

  // Test on GPU
  fp2_mul_gpu(&result, &a, &zero_val);
  cuda_synchronize_device(gpu_index);

  // Also test on CPU for comparison
  result_cpu = a * zero_val;

  EXPECT_TRUE(fp2_is_zero_gpu(&result));
  cuda_synchronize_device(gpu_index);
  // Verify GPU result matches CPU result
  EXPECT_TRUE(result == result_cpu) << "GPU result should match CPU result";
}

// Test inversion (on GPU)
TEST_F(Fp2ArithmeticTest, Inversion) {

  Fp2 a, a_inv, result, a_inv_cpu, result_cpu;

  a = test_utils_fp2::make_fp2_simple(5, 3);

  // Test on GPU
  fp2_inv_gpu(&a_inv, &a);
  cuda_synchronize_device(gpu_index);

  fp2_mul_gpu(&result, &a, &a_inv);
  cuda_synchronize_device(gpu_index);

  // Also test on CPU for comparison
  fp2_inv(a_inv_cpu, a);
  result_cpu = a * a_inv_cpu;

  // a * a^(-1) should equal 1
  EXPECT_TRUE(fp2_is_one(result));
  // Verify GPU result matches CPU result
  EXPECT_TRUE(result == result_cpu) << "GPU result should match CPU result";
}

// Test division (on GPU)
TEST_F(Fp2ArithmeticTest, Division) {

  Fp2 a, b, quotient, result, quotient_cpu, result_cpu;

  a = test_utils_fp2::make_fp2_simple(10, 6);
  b = test_utils_fp2::make_fp2_simple(5, 3);

  // Test on GPU
  fp2_div_gpu(&quotient, &a, &b);
  cuda_synchronize_device(gpu_index);

  fp2_mul_gpu(&result, &quotient, &b);
  cuda_synchronize_device(gpu_index);

  // Also test on CPU for comparison
  quotient_cpu = a / b;
  result_cpu = quotient_cpu * b;

  // quotient * b should equal a
  EXPECT_TRUE(result.c0 == a.c0);
  EXPECT_TRUE(result.c1 == a.c1);
  // Verify GPU result matches CPU result
  EXPECT_TRUE(result == result_cpu) << "GPU result should match CPU result";
}

// Test multiply by i (on GPU)
TEST_F(Fp2ArithmeticTest, MultiplyByI) {

  Fp2 a, result, result_cpu;

  // Test: (a + b*i) * i = -b + a*i
  a = test_utils_fp2::make_fp2_simple(5, 3);

  // Test on GPU
  fp2_mul_by_i_gpu(&result, &a);
  cuda_synchronize_device(gpu_index);

  // Also test on CPU for comparison
  fp2_mul_by_i(result_cpu, a);

  // Expected: (-3 + 5*i)
  Fp neg_three;
  fp_zero(neg_three);
  neg_three.limb[0] = 3;
  neg_three = -neg_three;

  EXPECT_TRUE(result.c0 == neg_three);
  EXPECT_EQ(result.c1.limb[0], 5);
  // Verify GPU result matches CPU result
  EXPECT_TRUE(result == result_cpu) << "GPU result should match CPU result";
}

// Test Frobenius map (on GPU)
TEST_F(Fp2ArithmeticTest, Frobenius) {

  Fp2 a, frob, conj, frob_cpu, conj_cpu;

  a = test_utils_fp2::make_fp2_simple(5, 3);

  // Test on GPU
  fp2_frobenius_gpu(&frob, &a);
  cuda_synchronize_device(gpu_index);

  fp2_conjugate_gpu(&conj, &a);
  cuda_synchronize_device(gpu_index);

  // Also test on CPU for comparison
  fp2_frobenius(frob_cpu, a);
  fp2_conjugate(conj_cpu, a);

  // Frobenius should equal conjugation for Fp2
  EXPECT_EQ(fp_cmp(frob.c0, conj.c0), ComparisonType::Equal);
  EXPECT_EQ(fp_cmp(frob.c1, conj.c1), ComparisonType::Equal);
  // Verify GPU result matches CPU result
  EXPECT_EQ(fp2_cmp(frob, frob_cpu), ComparisonType::Equal)
      << "GPU Frobenius should match CPU result";
  EXPECT_EQ(fp2_cmp(conj, conj_cpu), ComparisonType::Equal)
      << "GPU conjugation should match CPU result";
}

// ============================================================================
// Property-Based Tests
// ============================================================================

// Test addition associativity: (a + b) + c = a + (b + c) (on GPU)
TEST_F(Fp2PropertyTest, AdditionAssociativity) {

  for (int i = 0; i < 100; i++) {
    Fp2 a = random_value();
    Fp2 b = random_value();
    Fp2 c = random_value();

    Fp2 result1, result2, temp;

    // (a + b) + c (on GPU)
    fp2_add_gpu(&temp, &a, &b);
    fp2_add_gpu(&result1, &temp, &c);
    cuda_synchronize_device(gpu_index);

    // a + (b + c) (on GPU)
    fp2_add_gpu(&temp, &b, &c);
    fp2_add_gpu(&result2, &a, &temp);
    cuda_synchronize_device(gpu_index);

    EXPECT_EQ(fp2_cmp_gpu(&result1, &result2), ComparisonType::Equal)
        << "Addition associativity failed: (a+b)+c != a+(b+c)";
    cuda_synchronize_device(gpu_index);
  }
}

// Test multiplication associativity: (a * b) * c = a * (b * c) (on GPU)
TEST_F(Fp2PropertyTest, MultiplicationAssociativity) {

  for (int i = 0; i < 50; i++) {
    Fp2 a = random_value();
    Fp2 b = random_value();
    Fp2 c = random_value();

    Fp2 result1, result2, temp;

    // (a * b) * c (on GPU)
    fp2_mul_gpu(&temp, &a, &b);
    fp2_mul_gpu(&result1, &temp, &c);
    cuda_synchronize_device(gpu_index);

    // a * (b * c) (on GPU)
    fp2_mul_gpu(&temp, &b, &c);
    fp2_mul_gpu(&result2, &a, &temp);
    cuda_synchronize_device(gpu_index);

    EXPECT_EQ(fp2_cmp_gpu(&result1, &result2), ComparisonType::Equal)
        << "Multiplication associativity failed: (a*b)*c != a*(b*c)";
    cuda_synchronize_device(gpu_index);
  }
}

// Test distributivity: a * (b + c) = a*b + a*c (on GPU)
TEST_F(Fp2PropertyTest, MultiplicationDistributivity) {

  for (int i = 0; i < 50; i++) {
    Fp2 a = random_value();
    Fp2 b = random_value();
    Fp2 c = random_value();

    Fp2 result1, result2, temp1, temp2;

    // a * (b + c) (on GPU)
    fp2_add_gpu(&temp1, &b, &c);
    fp2_mul_gpu(&result1, &a, &temp1);
    cuda_synchronize_device(gpu_index);

    // a*b + a*c (on GPU)
    fp2_mul_gpu(&temp1, &a, &b);
    fp2_mul_gpu(&temp2, &a, &c);
    fp2_add_gpu(&result2, &temp1, &temp2);
    cuda_synchronize_device(gpu_index);

    EXPECT_EQ(fp2_cmp_gpu(&result1, &result2), ComparisonType::Equal)
        << "Distributivity failed: a*(b+c) != a*b + a*c";
    cuda_synchronize_device(gpu_index);
  }
}

// Test addition commutativity (on GPU)
TEST_F(Fp2PropertyTest, AdditionCommutativity) {

  for (int i = 0; i < 100; i++) {
    Fp2 a = random_value();
    Fp2 b = random_value();

    Fp2 result1, result2;
    fp2_add_gpu(&result1, &a, &b);
    fp2_add_gpu(&result2, &b, &a);
    cuda_synchronize_device(gpu_index);

    EXPECT_EQ(fp2_cmp_gpu(&result1, &result2), ComparisonType::Equal)
        << "Addition commutativity failed: a+b != b+a";
    cuda_synchronize_device(gpu_index);
  }
}

// Test multiplication commutativity (on GPU)
TEST_F(Fp2PropertyTest, MultiplicationCommutativity) {

  for (int i = 0; i < 50; i++) {
    Fp2 a = random_value();
    Fp2 b = random_value();

    Fp2 result1, result2;
    fp2_mul_gpu(&result1, &a, &b);
    fp2_mul_gpu(&result2, &b, &a);
    cuda_synchronize_device(gpu_index);

    EXPECT_EQ(fp2_cmp_gpu(&result1, &result2), ComparisonType::Equal)
        << "Multiplication commutativity failed: a*b != b*a";
    cuda_synchronize_device(gpu_index);
  }
}

// Test additive identity: a + 0 = a (on GPU)
TEST_F(Fp2PropertyTest, AdditiveIdentity) {

  for (int i = 0; i < 100; i++) {
    Fp2 a = random_value();
    Fp2 result;

    fp2_add_gpu(&result, &a, &zero);
    cuda_synchronize_device(gpu_index);

    EXPECT_EQ(fp2_cmp_gpu(&result, &a), ComparisonType::Equal)
        << "Additive identity failed: a + 0 != a";
    cuda_synchronize_device(gpu_index);
  }
}

// Test multiplicative identity: a * 1 = a (on GPU)
TEST_F(Fp2PropertyTest, MultiplicativeIdentity) {

  for (int i = 0; i < 100; i++) {
    Fp2 a = random_value();
    Fp2 result;

    fp2_mul_gpu(&result, &a, &one);
    cuda_synchronize_device(gpu_index);

    EXPECT_EQ(fp2_cmp_gpu(&result, &a), ComparisonType::Equal)
        << "Multiplicative identity failed: a * 1 != a";
    cuda_synchronize_device(gpu_index);
  }
}

// Test additive inverse: a + (-a) = 0 (on GPU)
TEST_F(Fp2PropertyTest, AdditiveInverse) {

  for (int i = 0; i < 100; i++) {
    Fp2 a = random_value();
    Fp2 neg_a, result;

    fp2_neg_gpu(&neg_a, &a);
    fp2_add_gpu(&result, &a, &neg_a);
    cuda_synchronize_device(gpu_index);

    EXPECT_TRUE(fp2_is_zero_gpu(&result))
        << "Additive inverse failed: a + (-a) != 0";
    cuda_synchronize_device(gpu_index);
  }
}

// Test multiplicative inverse: a * a^(-1) = 1 (on GPU)
TEST_F(Fp2PropertyTest, MultiplicativeInverse) {

  for (int i = 0; i < 50; i++) {
    Fp2 a = random_value();
    // Skip zero
    if (fp2_is_zero(a))
      continue;

    Fp2 a_inv, result;

    fp2_inv_gpu(&a_inv, &a);
    fp2_mul_gpu(&result, &a, &a_inv);
    cuda_synchronize_device(gpu_index);

    EXPECT_TRUE(fp2_is_one_gpu(&result))
        << "Multiplicative inverse failed: a * a^(-1) != 1";
    cuda_synchronize_device(gpu_index);
  }
}

// Test square vs multiply by self: a^2 = a * a (on GPU)
TEST_F(Fp2PropertyTest, SquareVsMultiply) {

  for (int i = 0; i < 50; i++) {
    Fp2 a = random_value();

    Fp2 square, multiply;
    fp2_square_gpu(&square, &a);
    fp2_mul_gpu(&multiply, &a, &a);
    cuda_synchronize_device(gpu_index);

    EXPECT_EQ(fp2_cmp_gpu(&square, &multiply), ComparisonType::Equal)
        << "Square vs multiply failed: a^2 != a*a";
    cuda_synchronize_device(gpu_index);
  }
}

// ============================================================================
// CUDA Kernel Tests
// ============================================================================

// Test CUDA kernel: array addition
TEST_F(Fp2CudaKernelTest, CudaKernelArrayAdd) {

  const int n = 1000;
  Fp2 *h_a = new Fp2[n];
  Fp2 *h_b = new Fp2[n];
  Fp2 *h_c = new Fp2[n];
  Fp2 *h_expected = new Fp2[n];

  // Initialize with random values
  for (int i = 0; i < n; i++) {
    h_a[i] = test_utils_fp2::random_fp2(rng);
    h_b[i] = test_utils_fp2::random_fp2(rng);
    // Compute expected result on host
    h_expected[i] = h_a[i] + h_b[i];
  }

  // Launch GPU kernel
  fp2_add_batch_on_host(stream, gpu_index, h_c, h_a, h_b, n);

  // Check CUDA errors (stream is already synchronized in fp2_add_batch_on_host)
  cuda_synchronize_stream(stream, gpu_index);

  // Verify results match host computation
  for (int i = 0; i < n; i++) {
    EXPECT_TRUE(h_c[i].c0 == h_expected[i].c0)
        << "GPU result mismatch at index " << i << " (c0)";
    EXPECT_TRUE(h_c[i].c1 == h_expected[i].c1)
        << "GPU result mismatch at index " << i << " (c1)";
  }

  delete[] h_a;
  delete[] h_b;
  delete[] h_c;
  delete[] h_expected;
}

// Test CUDA kernel: array multiplication
TEST_F(Fp2CudaKernelTest, CudaKernelArrayMul) {

  const int n = 1000;
  Fp2 *h_a = new Fp2[n];
  Fp2 *h_b = new Fp2[n];
  Fp2 *h_c = new Fp2[n];
  Fp2 *h_expected = new Fp2[n];

  // Initialize with random values
  for (int i = 0; i < n; i++) {
    h_a[i] = test_utils_fp2::random_fp2(rng);
    h_b[i] = test_utils_fp2::random_fp2(rng);
    // Compute expected result on host
    h_expected[i] = h_a[i] * h_b[i];
  }

  // Launch GPU kernel
  fp2_mul_batch_on_host(stream, gpu_index, h_c, h_a, h_b, n);

  // Check CUDA errors (stream is already synchronized in fp2_mul_batch_on_host)
  cuda_synchronize_stream(stream, gpu_index);

  // Verify results match host computation
  for (int i = 0; i < n; i++) {
    EXPECT_TRUE(h_c[i].c0 == h_expected[i].c0)
        << "GPU result mismatch at index " << i << " (c0)";
    EXPECT_TRUE(h_c[i].c1 == h_expected[i].c1)
        << "GPU result mismatch at index " << i << " (c1)";
  }

  delete[] h_a;
  delete[] h_b;
  delete[] h_c;
  delete[] h_expected;
}

// ============================================================================
// Curve Point Tests for G2
// ============================================================================

// Test is_on_curve_g2 with point at infinity
TEST_F(Fp2ArithmeticTest, CurveG2PointAtInfinity) {

  G2Affine point;
  g2_point_at_infinity(point);

  EXPECT_TRUE(g2_is_infinity(point)) << "Point should be at infinity";
  EXPECT_TRUE(is_on_curve_g2(point)) << "Point at infinity should be on curve";
}

// is_on_curve_g2 must accept the points of y^2 = x^3 + (1 + i) and reject the
// other points, on the host and on the device
TEST_F(Fp2ArithmeticTest, CurveG2OnCurveCheck) {
  std::vector<G2Affine> valid_points;
  for (uint32_t k = 1; k <= 10; k++) {
    valid_points.push_back(test_utils_fp2::g2_generator_multiple(k));
  }
  G2Affine minus_generator = g2_generator();
  minus_generator.y = -minus_generator.y;
  valid_points.push_back(minus_generator);

  G2Affine y_plus_one = g2_generator();
  y_plus_one.y = y_plus_one.y + one;
  // x = 2 + i, y^2 = x^3 + i: a point of the curve with coefficient i
  G2Affine other_curve = {
      {make_fp(2, 0, 0, 0, 0, 0, 0), make_fp(1, 0, 0, 0, 0, 0, 0)},
      {make_fp(0x5030665c24454ebaULL, 0x590cb198968bdd2eULL,
               0x796d319122a7df9aULL, 0xb65e502034d7f74dULL,
               0x5d05cf1a98042438ULL, 0x9d76443fcecbcf5bULL,
               0x36547cb476a21735ULL),
       make_fp(0xf77d8e62114c1e02ULL, 0xaf2a609252b8aef9ULL,
               0x54f338953de15c2dULL, 0xd808047c3a4693a9ULL,
               0xafbd2d2249a7ad67ULL, 0x45afd47edb31b753ULL,
               0x029542f56e0aa387ULL)},
      false};
  ASSERT_TRUE(other_curve.y * other_curve.y ==
              other_curve.x * other_curve.x * other_curve.x + i_unit);
  const std::vector<G2Affine> invalid_points = {y_plus_one, other_curve};

  std::vector<G2Affine> points = valid_points;
  points.insert(points.end(), invalid_points.begin(), invalid_points.end());
  const auto n = static_cast<uint32_t>(points.size());
  std::unique_ptr<bool[]> device_results(new bool[n]);
  is_on_curve_g2_batch_on_host(stream, gpu_index, device_results.get(),
                               points.data(), n);

  for (uint32_t i = 0; i < n; i++) {
    const bool expected = i < valid_points.size();
    EXPECT_EQ(is_on_curve_g2(points[i]), expected) << "host, point " << i;
    EXPECT_EQ(device_results[i], expected) << "device, point " << i;
  }
}

// fp2_mont_mul against the schoolbook product computed with fp_mont_mul.
// Montgomery-form components equal to p - 1 make the lazy sum a0 + a1 larger
// than p.
TEST_F(Fp2PropertyTest, MontgomeryMultiplication) {
  Fp one_fp, p_minus_one;
  fp_one(one_fp);
  fp_sub_raw(p_minus_one, fp_modulus(), one_fp);
  const Fp2 high = {p_minus_one, p_minus_one};

  const int n = 100;
  std::vector<Fp2> a(n), b(n);
  for (int i = 0; i < n; i++) {
    a[i] = random_value();
    b[i] = random_value();
    fp_to_montgomery(a[i].c0, a[i].c0);
    fp_to_montgomery(a[i].c1, a[i].c1);
    fp_to_montgomery(b[i].c0, b[i].c0);
    fp_to_montgomery(b[i].c1, b[i].c1);
  }
  a[0] = high;
  b[0] = high;
  b[1] = high;
  std::vector<Fp2> device_results(n);
  fp2_mul_batch_on_host(stream, gpu_index, device_results.data(), a.data(),
                        b.data(), n, true);

  for (int i = 0; i < n; i++) {
    Fp a0b0, a1b1, a0b1, a1b0;
    fp_mont_mul(a0b0, a[i].c0, b[i].c0);
    fp_mont_mul(a1b1, a[i].c1, b[i].c1);
    fp_mont_mul(a0b1, a[i].c0, b[i].c1);
    fp_mont_mul(a1b0, a[i].c1, b[i].c0);
    Fp2 expected;
    fp_sub(expected.c0, a0b0, a1b1);
    fp_add(expected.c1, a0b1, a1b0);

    Fp2 host_result;
    fp2_mont_mul(host_result, a[i], b[i]);
    EXPECT_TRUE(host_result == expected) << "host, index " << i;
    EXPECT_TRUE(device_results[i] == expected) << "device, index " << i;
  }
}
