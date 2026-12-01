#include "tests.h"
#include "secure_rng.h"

#include <array>
#include <limits>
#include <stdexcept>

namespace {

void require(bool condition, const char *message) {
  if (!condition) throw std::runtime_error(message);
}

} // namespace

void PirTest::test_secure_rng() {
  print_func_name(__FUNCTION__);

  // RFC 8439, section 2.3.2: key 00..1f, counter 1, and the block's nonce.
  utils::SecureRng::Key key{};
  for (size_t i = 0; i < key.size(); ++i) key[i] = static_cast<uint8_t>(i);
  const utils::SecureRng::Nonce nonce =
      {0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00};
  const std::array<uint8_t, 64> expected = {
      0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15,
      0x50, 0x0f, 0xdd, 0x1f, 0xa3, 0x20, 0x71, 0xc4,
      0xc7, 0xd1, 0xf4, 0xc7, 0x33, 0xc0, 0x68, 0x03,
      0x04, 0x22, 0xaa, 0x9a, 0xc3, 0xd4, 0x6c, 0x4e,
      0xd2, 0x82, 0x64, 0x46, 0x07, 0x9f, 0xaa, 0x09,
      0x14, 0xc2, 0xd7, 0x05, 0xd9, 0x8b, 0x02, 0xa2,
      0xb5, 0x12, 0x9c, 0xd1, 0xde, 0x16, 0x4e, 0xb9,
      0xcb, 0xd0, 0x83, 0xe8, 0xa2, 0x50, 0x3c, 0x4e};

  utils::SecureRng rng(key, nonce, 1);
  std::array<uint8_t, 64> actual{};
  for (size_t i = 0; i < 8; ++i) {
    const uint64_t word = rng();
    for (size_t j = 0; j < 8; ++j) {
      actual[8 * i + j] = static_cast<uint8_t>(word >> (8 * j));
    }
  }
  require(actual == expected, "SecureRng: RFC 8439 block vector mismatch");

  // Crossing a 64-byte boundary must be identical to starting at counter 1.
  utils::SecureRng continuous(key, nonce, 0);
  utils::SecureRng second_block(key, nonce, 1);
  for (size_t i = 0; i < 8; ++i) continuous();
  require(continuous() == second_block(),
          "SecureRng: discontinuity at a ChaCha20 block boundary");

  // The final block remains usable, but its stream must never wrap to zero.
  utils::SecureRng final_block(
      key, nonce, std::numeric_limits<uint32_t>::max());
  for (size_t i = 0; i < 8; ++i) final_block();
  bool exhaustion_threw = false;
  try {
    final_block();
  } catch (const std::overflow_error &) {
    exhaustion_threw = true;
  }
  require(exhaustion_threw, "SecureRng: exhausted block counter did not throw");

  BENCH_PRINT("RFC 8439 vector, block continuity and exhaustion: PASS");
}
