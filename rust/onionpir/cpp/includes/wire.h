#pragma once

#include "bv_keyswitch.h"
#include "gsw.h"
#include "mask_seed.h"
#include "pir.h"
#include "rlwe.h"

#include <cstdint>
#include <vector>

// Wire formats of what a client uploads. All sizes are fixed by the
// compiled-in parameters, so a blob of another parameter set is rejected by
// its length.
//
// A polynomial is packed limb after limb, each coefficient in bit_length(q_k
// - 1) bits, least significant bit first, then padded with zero bits to a
// whole byte: packed_poly_bytes() bytes.
//
//   query        seed || pack(c0)                          coefficient form
//   Galois keys  seed || pack(b[i][j]) for key i = 0 .. TREE_HEIGHT - 1
//                                      (galois element N / 2^i + 1),
//                                      digit j = 0 .. L_KS - 1     NTT form
//   RGSW key     seed || pack(c0[r]) for row r = 0 .. 2 * L_KEY - 1  NTT form
//
// The second polynomial of every ciphertext is its mask (see mask_seed.h).
// Deserializing fails (std::runtime_error) on a wrong length, a coefficient
// that is not below its modulus, or non-zero padding.
namespace wire {

size_t packed_poly_bytes(const PirParams &pir_params);
size_t query_bytes(const PirParams &pir_params);
size_t galois_keys_bytes(const PirParams &pir_params);
size_t gsw_key_bytes(const PirParams &pir_params);

void serialize_query(const PirParams &pir_params, const Seed &seed,
                     const RlweCt &query, std::vector<uint8_t> &out);
RlweCt deserialize_query(const PirParams &pir_params, const uint8_t *data,
                         size_t len);

void serialize_galois_keys(const PirParams &pir_params, const Seed &seed,
                           const bvks::BvGaloisKeys &keys,
                           std::vector<uint8_t> &out);
bvks::BvGaloisKeys deserialize_galois_keys(const PirParams &pir_params,
                                           const uint8_t *data, size_t len);

void serialize_gsw_key(const PirParams &pir_params, const Seed &seed,
                       const GSWCt &gsw, std::vector<uint8_t> &out);
GSWCt deserialize_gsw_key(const PirParams &pir_params, const uint8_t *data,
                          size_t len);

} // namespace wire
