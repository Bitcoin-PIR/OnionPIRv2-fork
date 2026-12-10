#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

// Masks derived from a public seed.
//
// An RLWE ciphertext is a pair (b, a) with a uniform: its "mask". The client
// derives every mask it uploads from a 32-byte seed and sends the seed
// instead; the server derives the same masks. The seed is public. This is
// the "pseudorandom component" of OnionPIRv2 (Chen and Ren, ePrint 2025/1142,
// Sections 3.3 and 3.4), which halves the query and the key material. ML-KEM
// derives its public matrix the same way (FIPS 203, Algorithm 7 SampleNTT);
// the expander here is ChaCha20 (RFC 8439) where ML-KEM uses SHAKE128.
//
// Mask polynomial `row` of object `stream`, limb k: the ChaCha20 keystream
// with key = seed, nonce = (stream, row, k) as three little-endian uint32 and
// block counter 0, read as little-endian uint64 words. Each word is masked to
// the bit length of q_k - 1 and kept if it is below q_k (rejection sampling),
// until N values are kept.
namespace wire {

constexpr size_t SeedBytes = 32;
using Seed = std::array<uint8_t, SeedBytes>;

enum class Stream : uint32_t {
  Query = 1,       // row 0: the query's mask, coefficient form
  GaloisKeys = 2,  // row i * L_KS + j: digit j of key i, NTT form
  GswKey = 3,      // row r: row r of the RGSW key, NTT form
};

// Writes K * N values, limb k at out + k * N, uniform in [0, qs[k]).
void expand_mask(const Seed &seed, Stream stream, uint32_t row,
                 const std::vector<uint64_t> &qs, size_t N, uint64_t *out);

} // namespace wire
