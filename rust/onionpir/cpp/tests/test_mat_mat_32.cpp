#include "tests.h"

#include <random>

// level_mat_mat_32 against a 128-bit reference, on shapes where the plain
// 64-bit sum of n products overflows (n * q^2 >= 2^64). The first row of A
// and all of B hold q - 1, the largest possible terms; the other rows are
// random.
void PirTest::test_mat_mat_32() {
  print_func_name(__FUNCTION__);
  struct Shape {
    size_t n;
    unsigned q_bits;
  };
  const Shape shapes[] = {
      {512, 29}, {1024, 29}, {128, 30}, {224, 30}, {256, 30},
      {512, 30}, {1024, 31}, {64, 32}};
  const size_t m = 3, levels = 2;
  std::mt19937_64 rng(20261210);
  bool all_ok = true;

  for (const Shape &shape : shapes) {
    const size_t n = shape.n;
    const uint64_t q = (uint64_t{1} << shape.q_bits) - 1;
    std::vector<uint32_t> A(levels * m * n), B(levels * n * 2);
    for (size_t level = 0; level < levels; level++) {
      for (size_t i = 0; i < m; i++) {
        for (size_t k = 0; k < n; k++) {
          A[level * m * n + i * n + k] =
              (i == 0) ? static_cast<uint32_t>(q - 1) : static_cast<uint32_t>(rng() % q);
        }
      }
      for (size_t k = 0; k < 2 * n; k++) {
        B[level * n * 2 + k] =
            (level == 0) ? static_cast<uint32_t>(q - 1) : static_cast<uint32_t>(rng() % q);
      }
    }

    std::vector<uint64_t> out(levels * m * 2, 0);
    level_mat_mat_32(A.data(), B.data(), out.data(), m, n, levels, q);

    bool ok = true;
    for (size_t level = 0; level < levels && ok; level++) {
      for (size_t i = 0; i < m && ok; i++) {
        uint128_t want0 = 0, want1 = 0;
        for (size_t k = 0; k < n; k++) {
          const uint128_t a = A[level * m * n + i * n + k];
          want0 += a * B[level * n * 2 + 2 * k];
          want1 += a * B[level * n * 2 + 2 * k + 1];
        }
        ok = out[level * m * 2 + 2 * i] == static_cast<uint64_t>(want0 % q) &&
             out[level * m * 2 + 2 * i + 1] == static_cast<uint64_t>(want1 % q);
      }
    }
    BENCH_PRINT("n = " << n << ", " << shape.q_bits << "-bit modulus: " << (ok ? "ok" : "WRONG"));
    all_ok = all_ok && ok;
  }

  if (all_ok) {
    std::cout << color_green() << "Success!" << color_reset() << std::endl;
  } else {
    std::cout << color_red() << "Failure!" << color_reset() << std::endl;
  }
}
