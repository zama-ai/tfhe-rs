#include "curve.h"
#include "device.h"
#include "fp.h"
#include "fp2.h"
#include <cstdint>
#include <cstring>
#include <cuda_runtime.h>
#include <gtest/gtest.h>
#include <vector>

// k * G in normal form, affine coordinates (x then y), 64-bit words with the
// least significant word first. Computed with an independent implementation
// of the affine formulas on integers (not with this library).
template <size_t Words> struct ExpectedMultiple {
  uint32_t k;
  uint64_t xy[Words];
};

const ExpectedMultiple<14> G1_EXPECTED_MULTIPLES[] = {
    {2,
     {
         0x15e8a9c7cef7bfbeULL,
         0xd0ccf2ab8e3b8b97ULL,
         0xbccb5f0d385cfa7bULL,
         0xddda5281bb7e4573ULL,
         0x319098980c1dfea2ULL,
         0x69c8b5b9ca667d85ULL,
         0x0bda6ef23430a83eULL,
         0xa0585722b8e15f87ULL,
         0xaef957442e7fddd4ULL,
         0x13e34589a5a0322cULL,
         0xa8362ec8de037695ULL,
         0x16caa5f25dc984dfULL,
         0x052af9295749041dULL,
         0x29f1e98eb5882e78ULL,
     }},
    {3,
     {
         0x63a5fa363f782eacULL,
         0x57685abbca8c369cULL,
         0x827385ab765dce01ULL,
         0x4604c67a9d16a87eULL,
         0x85564c5689e44e46ULL,
         0x33c342b1c2bbee46ULL,
         0x22d31e09270bb02aULL,
         0xa3cb1823fb597c95ULL,
         0xaa02be9779fb3dd0ULL,
         0x02dd391acc1af65cULL,
         0xb87f1c61086a34d9ULL,
         0x9fd5c676b2be94d3ULL,
         0x0458b2cc30f4d610ULL,
         0x208cd9876b2b70c5ULL,
     }},
    {16,
     {
         0xe507700687541235ULL,
         0xc95504468fa9f558ULL,
         0x6acbc39854929bacULL,
         0xa7c8b62787a8363aULL,
         0x6b590eccd8c8dd10ULL,
         0x07c2371d0482bb2fULL,
         0x0cd4b9d2ffac07b5ULL,
         0x9ac14cb679b627caULL,
         0x79841ab6bcd8a659ULL,
         0x0708d84de4cda663ULL,
         0x28b19cda428315a6ULL,
         0xf78f1da38e17f0a5ULL,
         0x85b9294a79b2a91eULL,
         0x2e05e8eede408390ULL,
     }},
    {55,
     {
         0x277aa7b957b08665ULL,
         0x5cdcbe55da496783ULL,
         0xc5c8a3d48e576d33ULL,
         0x15dd21efc2210db3ULL,
         0x51c131e53c64dd55ULL,
         0x0823679c12b8d566ULL,
         0x33b47b653a82f80cULL,
         0xa8c055cb5392f044ULL,
         0x08ddc630448ca3d3ULL,
         0xaffa46f2c6bf873eULL,
         0xd085fef33850e030ULL,
         0x41689eb7b20ef8a9ULL,
         0x87162eccf9a20e25ULL,
         0x13b53b0aff10a02fULL,
     }},
};

const ExpectedMultiple<28> G2_EXPECTED_MULTIPLES[] = {
    {2,
     {
         0xcf58d56faec1068cULL, 0x739cf6e074504cd0ULL, 0x1e4980e6c3127015ULL,
         0x3faf8314c80fddbeULL, 0x70efce003407c356ULL, 0x3b39630ab92bfd6fULL,
         0x0bd31a86a39d6654ULL, 0x514c41d32697c571ULL, 0x8a742fb3db03650bULL,
         0x7574302dfe75a53eULL, 0x3ca48f1c1a0f3c87ULL, 0xf4a55b3c849ba7d3ULL,
         0x19d4665ba4e733f9ULL, 0x28b2e07429fe0e8eULL, 0x95a1c683f45984d2ULL,
         0xad34988580d167abULL, 0x58bcbe0756603a32ULL, 0x7742a752aa255d97ULL,
         0x163c4aa89aea6436ULL, 0x9f2ea730891740eeULL, 0x0a42416ab39236b1ULL,
         0x78610f2d558b81b1ULL, 0x0bb4ecbc6208e8d6ULL, 0xc3fda2e431484c8dULL,
         0x0c75baffc3734efaULL, 0xea736fa020819917ULL, 0xb9713ca0d1b9308dULL,
         0x18e07c73c312f791ULL,
     }},
    {3,
     {
         0xba74a034bbbbeb11ULL, 0x7ea54db2316402fcULL, 0xd78257e758ad4285ULL,
         0xfe549493ae1354baULL, 0x62016c7055a131f0ULL, 0x94d0dad45c92ce6cULL,
         0x1c1dca21ae2fd605ULL, 0xe2a831fc4e3ab7fcULL, 0x379e5990315838deULL,
         0xda4fe526e7e314abULL, 0x0998e92f689cd169ULL, 0x1660121e001a9aacULL,
         0x612f9e0eacd6ea51ULL, 0x3ab61c8b695521e6ULL, 0x816e199a9c3bad50ULL,
         0x8a9114fcce466762ULL, 0x57870c9675948791ULL, 0x9b6a3b4a72d9d906ULL,
         0x3141c427d9a051beULL, 0xc97773b31675116cULL, 0x2faa04cea8ea0f26ULL,
         0xdd8b98969309a253ULL, 0x756d4f1851df18cbULL, 0x065efd97404c1677ULL,
         0x93843c9a8831b8caULL, 0x3921b48e16b7f1c0ULL, 0x024f44dbef7ccf8aULL,
         0x2f39f22c8df59eecULL,
     }},
    {16,
     {
         0xd5f73f4d4be2b54dULL, 0x7ad2f02764ee2e02ULL, 0x3aabf925b6563b48ULL,
         0x4fc490737e66cdcdULL, 0xfba07de48409b45cULL, 0x1b0861167037e743ULL,
         0x2b1503ee8dd10d4cULL, 0x78c05ee5c71af68dULL, 0x48a9b21fcb54e7d6ULL,
         0x47016250d2a0f867ULL, 0x2badea5c9cd93b15ULL, 0xf735397fba5a0b2cULL,
         0x4ee9abb252f9b64bULL, 0x175332488839a0e3ULL, 0x44c84a47d170a7a9ULL,
         0xa1e67d6109c32ae9ULL, 0xd7ab36ef14fb3d29ULL, 0x0b0247a836f68972ULL,
         0xdff8b347b9b80deeULL, 0x06b7e98edee0448cULL, 0x3370af51d04874c9ULL,
         0xdbbd85953c5b52ddULL, 0x7e9a7c131fcb0a7eULL, 0x6d12e1dce2a85867ULL,
         0x0231a80132497119ULL, 0x33487872de9bd6a2ULL, 0x3f1ef881e444ca63ULL,
         0x05722d21c8e23378ULL,
     }},
    {55,
     {
         0x3a4ade136ef801caULL, 0x4874d4dc980b710bULL, 0x9809bf708ca2c1f2ULL,
         0xba7ac1e09522d9abULL, 0xa56ef1d985290f3dULL, 0xd106d2da8eddf5abULL,
         0x11710cf652a95026ULL, 0xa53ed12e2d84abc3ULL, 0x45fe347149d98322ULL,
         0x038997916ad4eba9ULL, 0xe8c56dcdfa4ff684ULL, 0x9614bf6cebe618f1ULL,
         0x885b85270b6a426cULL, 0x30120d92ed97e6a9ULL, 0x7bab6a10148d83d6ULL,
         0x899dd75bf3c28b91ULL, 0x1ef3b1d6000c41c0ULL, 0xae201f765cf48664ULL,
         0x7c5aca1022853590ULL, 0x3b710e11f24185cfULL, 0x34779a0755cd3414ULL,
         0xf46eaddb3acc8963ULL, 0x7014c3f29021cffaULL, 0x935b9e4ba717fcc3ULL,
         0x7ff24e9891e6d17dULL, 0x7a1028487fcc621aULL, 0x089bccf9631a5c40ULL,
         0x2db6580f274b2e96ULL,
     }},
};

template <typename PointType> struct PointTestTraits;

template <> struct PointTestTraits<G1Affine> {
  static const G1Affine &generator() { return g1_generator(); }
  static const auto &expected_multiples() { return G1_EXPECTED_MULTIPLES; }
};

template <> struct PointTestTraits<G2Affine> {
  static const G2Affine &generator() { return g2_generator(); }
  static const auto &expected_multiples() { return G2_EXPECTED_MULTIPLES; }
};

// Test fixture for the affine point operations of G1 and G2
template <typename PointType> class PointOpsTest : public ::testing::Test {
protected:
  using Traits = PointTestTraits<PointType>;

  void SetUp() override {
    if (!cuda_is_available()) {
      GTEST_SKIP() << "CUDA not available";
    }
    stream = cuda_create_stream(gpu_index);
  }

  void TearDown() override {
    for (PointType *d_point : device_points) {
      cuda_drop_with_size_tracking_async(d_point, stream, gpu_index, true);
    }
    if (stream != nullptr) {
      cuda_synchronize_stream(stream, gpu_index);
      cuda_destroy_stream(stream, gpu_index);
    }
  }

  // Returns the expected k * G for a k of the expected multiples table
  PointType expected(uint32_t k) {
    for (const auto &multiple : Traits::expected_multiples()) {
      if (multiple.k == k) {
        PointType point;
        point.infinity = false;
        static_assert(sizeof(point.x) + sizeof(point.y) == sizeof(multiple.xy),
                      "the table must hold x and y");
        std::memcpy(&point.x, multiple.xy, sizeof(point.x));
        std::memcpy(&point.y, multiple.xy + sizeof(point.x) / sizeof(uint64_t),
                    sizeof(point.y));
        return point;
      }
    }
    PANIC("no expected value for this multiple");
  }

  PointType infinity() {
    PointType point;
    std::memset(&point, 0, sizeof(point));
    point.infinity = true;
    return point;
  }

  // Allocates a device point. With a host point in normal form, the device
  // point is set to it in Montgomery form.
  PointType *to_device(const PointType *point = nullptr) {
    uint64_t size_tracker = 0;
    auto *d_point =
        static_cast<PointType *>(cuda_malloc_with_size_tracking_async(
            sizeof(PointType), stream, gpu_index, size_tracker, true));
    device_points.push_back(d_point);
    PointType point_mont;
    if (point == nullptr) {
      point_mont = infinity();
    } else {
      point_mont = *point;
      point_to_montgomery_inplace(point_mont);
    }
    cuda_memcpy_with_size_tracking_async_to_gpu(
        d_point, &point_mont, sizeof(PointType), stream, gpu_index, true);
    return d_point;
  }

  // Returns a device point in Montgomery form as a host point in normal form
  PointType to_host(const PointType *d_point) {
    PointType *d_normal = to_device();
    point_from_montgomery<PointType>(stream, gpu_index, d_normal, d_point);
    PointType point;
    cuda_memcpy_async_to_cpu(&point, d_normal, sizeof(PointType), stream,
                             gpu_index);
    cuda_synchronize_stream(stream, gpu_index);
    return point;
  }

  uint32_t gpu_index = 0;
  cudaStream_t stream = nullptr;
  std::vector<PointType *> device_points;
};

using PointTypes = ::testing::Types<G1Affine, G2Affine>;
TYPED_TEST_SUITE(PointOpsTest, PointTypes);

// Doubling, addition and scalar multiplication give the exact expected point
TYPED_TEST(PointOpsTest, MultiplesOfGenerator) {
  const TypeParam &G = TestFixture::Traits::generator();
  TypeParam *d_G = this->to_device(&G);
  TypeParam *d_2G = this->to_device();
  TypeParam *d_3G = this->to_device();
  TypeParam *d_G_plus_G = this->to_device();

  point_double<TypeParam>(this->stream, this->gpu_index, d_2G, d_G);
  EXPECT_TRUE(this->to_host(d_2G) == this->expected(2)) << "double(G)";

  point_add<TypeParam>(this->stream, this->gpu_index, d_3G, d_G, d_2G);
  EXPECT_TRUE(this->to_host(d_3G) == this->expected(3)) << "G + 2G";

  point_add<TypeParam>(this->stream, this->gpu_index, d_G_plus_G, d_G, d_G);
  EXPECT_TRUE(this->to_host(d_G_plus_G) == this->expected(2)) << "G + G";

  // G -> 2G -> 4G -> 8G -> 16G
  TypeParam *d_point = this->to_device(&G);
  TypeParam *d_temp = this->to_device();
  for (int i = 0; i < 4; i++) {
    point_double<TypeParam>(this->stream, this->gpu_index, d_temp, d_point);
    std::swap(d_point, d_temp);
  }
  EXPECT_TRUE(this->to_host(d_point) == this->expected(16)) << "four doublings";

  TypeParam *d_result = this->to_device();
  single_point_scalar_mul<TypeParam>(this->stream, this->gpu_index, d_result,
                                     d_G, 1);
  EXPECT_TRUE(this->to_host(d_result) == G) << "1 * G";
  for (uint32_t k : {2, 3, 16, 55}) {
    single_point_scalar_mul<TypeParam>(this->stream, this->gpu_index, d_result,
                                       d_G, k);
    EXPECT_TRUE(this->to_host(d_result) == this->expected(k)) << k << " * G";
  }
}

// Additions and doublings where an input or the result is the point at
// infinity
TYPED_TEST(PointOpsTest, InfinityCases) {
  const TypeParam &G = TestFixture::Traits::generator();
  TypeParam minus_G = G;
  minus_G.y = -minus_G.y;
  TypeParam *d_G = this->to_device(&G);
  TypeParam *d_minus_G = this->to_device(&minus_G);
  TypeParam *d_inf = this->to_device();
  TypeParam *d_result = this->to_device();

  point_add<TypeParam>(this->stream, this->gpu_index, d_result, d_inf, d_G);
  EXPECT_TRUE(this->to_host(d_result) == G) << "infinity + G";

  point_add<TypeParam>(this->stream, this->gpu_index, d_result, d_G, d_inf);
  EXPECT_TRUE(this->to_host(d_result) == G) << "G + infinity";

  point_add<TypeParam>(this->stream, this->gpu_index, d_result, d_inf, d_inf);
  EXPECT_TRUE(this->to_host(d_result).infinity) << "infinity + infinity";

  point_add<TypeParam>(this->stream, this->gpu_index, d_result, d_G, d_minus_G);
  EXPECT_TRUE(this->to_host(d_result).infinity) << "G + (-G)";

  point_double<TypeParam>(this->stream, this->gpu_index, d_result, d_inf);
  EXPECT_TRUE(this->to_host(d_result).infinity) << "double(infinity)";

  single_point_scalar_mul<TypeParam>(this->stream, this->gpu_index, d_result,
                                     d_G, 0);
  EXPECT_TRUE(this->to_host(d_result).infinity) << "0 * G";
}
