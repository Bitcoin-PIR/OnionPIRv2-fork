#pragma once

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <random>
#include <stdexcept>

namespace utils {

// A UniformRandomBitGenerator backed by IETF ChaCha20 (RFC 8439, section
// 2.3). Production instances must come from make_rng(); the explicit key and
// nonce constructor is for deterministic tests and known-answer vectors.
//
// One instance produces at most 2^32 64-byte blocks. Exhaustion throws rather
// than wrapping the block counter and repeating the stream.
class SecureRng {
public:
  using result_type = uint64_t;
  using Key = std::array<uint8_t, 32>;
  using Nonce = std::array<uint8_t, 12>;

  explicit SecureRng(const Key &key) : SecureRng(key, Nonce{}, 0) {}

  SecureRng(const Key &key, const Nonce &nonce, uint32_t initial_counter = 0)
      : counter_(initial_counter) {
    for (size_t i = 0; i < key_words_.size(); ++i) {
      key_words_[i] = load32(key.data() + 4 * i);
    }
    for (size_t i = 0; i < nonce_words_.size(); ++i) {
      nonce_words_[i] = load32(nonce.data() + 4 * i);
    }
  }

  static constexpr result_type min() { return result_type{0}; }
  static constexpr result_type max() {
    return std::numeric_limits<result_type>::max();
  }

  result_type operator()() {
    if (word_index_ == block_.size() / 2) generate_block();
    const size_t i = 2 * word_index_++;
    return static_cast<result_type>(block_[i]) |
           (static_cast<result_type>(block_[i + 1]) << 32);
  }

private:
  static uint32_t load32(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
  }

  static void quarter_round(uint32_t &a, uint32_t &b, uint32_t &c,
                            uint32_t &d) {
    a += b;
    d = std::rotl(d ^ a, 16);
    c += d;
    b = std::rotl(b ^ c, 12);
    a += b;
    d = std::rotl(d ^ a, 8);
    c += d;
    b = std::rotl(b ^ c, 7);
  }

  void generate_block() {
    if (exhausted_) {
      throw std::overflow_error("SecureRng: ChaCha20 block counter exhausted");
    }

    std::array<uint32_t, 16> initial = {
        0x61707865U, 0x3320646eU, 0x79622d32U, 0x6b206574U,
        key_words_[0], key_words_[1], key_words_[2], key_words_[3],
        key_words_[4], key_words_[5], key_words_[6], key_words_[7],
        counter_, nonce_words_[0], nonce_words_[1], nonce_words_[2]};
    auto working = initial;
    for (size_t round = 0; round < 10; ++round) {
      quarter_round(working[0], working[4], working[8], working[12]);
      quarter_round(working[1], working[5], working[9], working[13]);
      quarter_round(working[2], working[6], working[10], working[14]);
      quarter_round(working[3], working[7], working[11], working[15]);
      quarter_round(working[0], working[5], working[10], working[15]);
      quarter_round(working[1], working[6], working[11], working[12]);
      quarter_round(working[2], working[7], working[8], working[13]);
      quarter_round(working[3], working[4], working[9], working[14]);
    }
    for (size_t i = 0; i < block_.size(); ++i) block_[i] = working[i] + initial[i];
    word_index_ = 0;

    if (counter_ == std::numeric_limits<uint32_t>::max()) {
      exhausted_ = true;
    } else {
      ++counter_;
    }
  }

  std::array<uint32_t, 8> key_words_{};
  std::array<uint32_t, 3> nonce_words_{};
  uint32_t counter_ = 0;
  bool exhausted_ = false;
  std::array<uint32_t, 16> block_{};
  size_t word_index_ = block_.size() / 2;
};

// Fill both the key and nonce from the platform's random device. Emscripten
// routes this through Web Crypto; current Apple/libc++, Linux/libstdc++ and
// MinGW-w64 (GCC 9.2+) implementations use OS or hardware entropy. A failure
// throws; no fixed-seed or weaker-engine fallback is introduced here.
inline SecureRng make_rng() {
  static_assert(std::numeric_limits<std::random_device::result_type>::digits >= 32,
                "SecureRng requires at least 32 bits per random_device draw");
  std::random_device device;
  SecureRng::Key key{};
  SecureRng::Nonce nonce{};
  auto fill = [&device](auto &bytes) {
    for (size_t i = 0; i < bytes.size(); i += 4) {
      const uint32_t word = static_cast<uint32_t>(device());
      for (size_t j = 0; j < 4; ++j) {
        bytes[i + j] = static_cast<uint8_t>(word >> (8 * j));
      }
    }
  };
  fill(key);
  fill(nonce);
  return SecureRng(key, nonce);
}

} // namespace utils
