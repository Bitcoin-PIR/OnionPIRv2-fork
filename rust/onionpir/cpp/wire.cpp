#include "wire.h"

#include "database_constants.h"
#include "secure_rng.h"

#include <bit>
#include <cstring>
#include <stdexcept>
#include <string>

namespace wire {

namespace {

constexpr size_t N = DBConsts::PolyDegree;

inline unsigned coeff_bits(uint64_t q) {
  return static_cast<unsigned>(std::bit_width(q - 1));
}

// Appends `count` values of `width` bits each, least significant bit first.
struct BitWriter {
  uint8_t *p;
  unsigned __int128 acc = 0;
  unsigned bits = 0;

  void put(const uint64_t *values, size_t count, unsigned width) {
    for (size_t i = 0; i < count; ++i) {
      acc |= static_cast<unsigned __int128>(values[i]) << bits;
      bits += width;
      while (bits >= 8) {
        *p++ = static_cast<uint8_t>(acc);
        acc >>= 8;
        bits -= 8;
      }
    }
  }
  void pad_to_byte() {
    if (bits != 0) {
      *p++ = static_cast<uint8_t>(acc);
      acc = 0;
      bits = 0;
    }
  }
};

struct BitReader {
  const uint8_t *p;
  unsigned __int128 acc = 0;
  unsigned bits = 0;

  // Reads `count` values of `width` bits; each must be below q.
  void get(uint64_t *values, size_t count, unsigned width, uint64_t q) {
    const uint64_t mask =
        width == 64 ? ~uint64_t{0} : ((uint64_t{1} << width) - 1);
    for (size_t i = 0; i < count; ++i) {
      while (bits < width) {
        acc |= static_cast<unsigned __int128>(*p++) << bits;
        bits += 8;
      }
      const uint64_t v = static_cast<uint64_t>(acc) & mask;
      acc >>= width;
      bits -= width;
      if (v >= q) throw std::runtime_error("wire: coefficient not below its modulus");
      values[i] = v;
    }
  }
  void skip_padding() {
    if (acc != 0) throw std::runtime_error("wire: non-zero padding bits");
    bits = 0;
  }
};

void pack_poly(const std::vector<uint64_t> &qs, const uint64_t *poly, BitWriter &w) {
  for (size_t k = 0; k < qs.size(); ++k) w.put(poly + k * N, N, coeff_bits(qs[k]));
  w.pad_to_byte();
}

void unpack_poly(const std::vector<uint64_t> &qs, uint64_t *poly, BitReader &r) {
  for (size_t k = 0; k < qs.size(); ++k) r.get(poly + k * N, N, coeff_bits(qs[k]), qs[k]);
  r.skip_padding();
}

void check_len(size_t len, size_t want, const char *what) {
  if (len != want) {
    throw std::runtime_error(std::string("wire: ") + what + " is " +
                             std::to_string(len) + " bytes, expected " +
                             std::to_string(want));
  }
}

Seed read_seed(const uint8_t *data) {
  Seed seed;
  std::memcpy(seed.data(), data, SeedBytes);
  return seed;
}

uint32_t galois_element(size_t key_index) {
  return static_cast<uint32_t>((N >> key_index) + 1);
}

}  // namespace

void expand_mask(const Seed &seed, Stream stream, uint32_t row,
                 const std::vector<uint64_t> &qs, size_t n, uint64_t *out) {
  for (size_t k = 0; k < qs.size(); ++k) {
    const uint64_t q = qs[k];
    const unsigned width = coeff_bits(q);
    const uint64_t mask =
        width == 64 ? ~uint64_t{0} : ((uint64_t{1} << width) - 1);
    const uint32_t words[3] = {static_cast<uint32_t>(stream), row,
                               static_cast<uint32_t>(k)};
    utils::SecureRng::Nonce nonce;
    for (size_t i = 0; i < 3; ++i) {
      for (size_t j = 0; j < 4; ++j) {
        nonce[4 * i + j] = static_cast<uint8_t>(words[i] >> (8 * j));
      }
    }
    utils::SecureRng stream_rng(seed, nonce);
    uint64_t *limb = out + k * n;
    for (size_t i = 0; i < n;) {
      const uint64_t v = stream_rng() & mask;
      if (v < q) limb[i++] = v;
    }
  }
}

size_t packed_poly_bytes(const PirParams &pir_params) {
  size_t bits = 0;
  for (uint64_t q : pir_params.get_rns_mods()) bits += N * coeff_bits(q);
  return (bits + 7) / 8;
}

size_t query_bytes(const PirParams &pir_params) {
  return SeedBytes + packed_poly_bytes(pir_params);
}

size_t galois_keys_bytes(const PirParams &pir_params) {
  return SeedBytes + pir_params.get_expan_height() * DBConsts::L_KS *
                         packed_poly_bytes(pir_params);
}

size_t gsw_key_bytes(const PirParams &pir_params) {
  return SeedBytes + 2 * pir_params.get_l_key() * packed_poly_bytes(pir_params);
}

void serialize_query(const PirParams &pir_params, const Seed &seed,
                     const RlweCt &query, std::vector<uint8_t> &out) {
  const auto &qs = pir_params.get_rns_mods();
  if (query.ntt_form || query.c0.size() != qs.size() * N)
    throw std::invalid_argument("wire: query must be K * N coefficients, coefficient form");
  out.assign(query_bytes(pir_params), 0);
  std::memcpy(out.data(), seed.data(), SeedBytes);
  BitWriter w{out.data() + SeedBytes};
  pack_poly(qs, query.c0.data(), w);
}

RlweCt deserialize_query(const PirParams &pir_params, const uint8_t *data,
                         size_t len) {
  check_len(len, query_bytes(pir_params), "query");
  const auto &qs = pir_params.get_rns_mods();
  RlweCt ct;
  ct.resize(qs.size() * N);
  ct.ntt_form = false;
  BitReader r{data + SeedBytes};
  unpack_poly(qs, ct.c0.data(), r);
  expand_mask(read_seed(data), Stream::Query, 0, qs, N, ct.c1.data());
  return ct;
}

void serialize_galois_keys(const PirParams &pir_params, const Seed &seed,
                           const bvks::BvGaloisKeys &keys,
                           std::vector<uint8_t> &out) {
  const auto &qs = pir_params.get_rns_mods();
  const size_t num_keys = pir_params.get_expan_height();
  if (keys.keys.size() != num_keys)
    throw std::invalid_argument("wire: unexpected number of Galois keys");
  out.assign(galois_keys_bytes(pir_params), 0);
  std::memcpy(out.data(), seed.data(), SeedBytes);
  BitWriter w{out.data() + SeedBytes};
  for (size_t i = 0; i < num_keys; ++i) {
    const bvks::BvKeySwitchKey &key = keys.keys[i];
    if (key.galois_k != galois_element(i) || key.cts.size() != DBConsts::L_KS)
      throw std::invalid_argument("wire: unexpected Galois key shape");
    for (const bvks::BvRlweCt &ct : key.cts) {
      if (ct.b.size() != qs.size() * N)
        throw std::invalid_argument("wire: unexpected Galois key row size");
      pack_poly(qs, ct.b.data(), w);
    }
  }
}

bvks::BvGaloisKeys deserialize_galois_keys(const PirParams &pir_params,
                                           const uint8_t *data, size_t len) {
  check_len(len, galois_keys_bytes(pir_params), "Galois key blob");
  const auto &qs = pir_params.get_rns_mods();
  const size_t num_keys = pir_params.get_expan_height();
  const Seed seed = read_seed(data);
  BitReader r{data + SeedBytes};
  bvks::BvGaloisKeys keys;
  keys.keys.resize(num_keys);
  for (size_t i = 0; i < num_keys; ++i) {
    bvks::BvKeySwitchKey &key = keys.keys[i];
    key.galois_k = galois_element(i);
    key.cts.resize(DBConsts::L_KS);
    for (size_t j = 0; j < DBConsts::L_KS; ++j) {
      bvks::BvRlweCt &ct = key.cts[j];
      ct.a.resize(qs.size() * N);
      ct.b.resize(qs.size() * N);
      unpack_poly(qs, ct.b.data(), r);
      expand_mask(seed, Stream::GaloisKeys,
                  static_cast<uint32_t>(i * DBConsts::L_KS + j), qs, N,
                  ct.a.data());
    }
  }
  return keys;
}

void serialize_gsw_key(const PirParams &pir_params, const Seed &seed,
                       const GSWCt &gsw, std::vector<uint8_t> &out) {
  const auto &qs = pir_params.get_rns_mods();
  const size_t rows = 2 * pir_params.get_l_key();
  const size_t poly = qs.size() * N;
  if (gsw.size() != rows)
    throw std::invalid_argument("wire: unexpected number of RGSW rows");
  out.assign(gsw_key_bytes(pir_params), 0);
  std::memcpy(out.data(), seed.data(), SeedBytes);
  BitWriter w{out.data() + SeedBytes};
  for (const std::vector<uint64_t> &row : gsw) {
    if (row.size() != 2 * poly)
      throw std::invalid_argument("wire: unexpected RGSW row size");
    pack_poly(qs, row.data(), w);
  }
}

GSWCt deserialize_gsw_key(const PirParams &pir_params, const uint8_t *data,
                          size_t len) {
  check_len(len, gsw_key_bytes(pir_params), "RGSW key blob");
  const auto &qs = pir_params.get_rns_mods();
  const size_t rows = 2 * pir_params.get_l_key();
  const size_t poly = qs.size() * N;
  const Seed seed = read_seed(data);
  BitReader r{data + SeedBytes};
  GSWCt gsw(rows);
  for (size_t row = 0; row < rows; ++row) {
    gsw[row].resize(2 * poly);
    unpack_poly(qs, gsw[row].data(), r);
    expand_mask(seed, Stream::GswKey, static_cast<uint32_t>(row), qs, N,
                gsw[row].data() + poly);
  }
  return gsw;
}

}  // namespace wire
