#include "tests.h"
#include "wire.h"

#include <bit>
#include <functional>
#include <stdexcept>

// Seeded, bit-packed wire formats (wire.h): the masks are the documented
// ChaCha20 keystream, every blob has its fixed size and survives a round
// trip, and malformed blobs are rejected.
void PirTest::test_wire() {
  print_func_name(__FUNCTION__);
  constexpr size_t N = DBConsts::PolyDegree;
  PirParams pir_params(1000);
  const auto &qs = pir_params.get_rns_mods();
  const size_t poly = qs.size() * N;
  size_t passed = 0, total = 0;
  auto check = [&](bool ok, const char *what) {
    ++total;
    passed += ok ? 1 : 0;
    BENCH_PRINT((ok ? "ok     " : "WRONG  ") << what);
  };
  auto rejects = [](const std::function<void()> &f) {
    try {
      f();
    } catch (const std::runtime_error &) {
      return true;
    }
    return false;
  };

  // ---- masks ----
  wire::Seed seed{};
  for (size_t i = 0; i < seed.size(); ++i) seed[i] = static_cast<uint8_t>(i);
  std::vector<uint64_t> m1(poly), m2(poly), m3(poly), m4(poly);
  wire::expand_mask(seed, wire::Stream::Query, 0, qs, N, m1.data());
  wire::expand_mask(seed, wire::Stream::Query, 0, qs, N, m2.data());
  wire::expand_mask(seed, wire::Stream::Query, 1, qs, N, m3.data());
  wire::expand_mask(seed, wire::Stream::GswKey, 0, qs, N, m4.data());
  bool in_range = true;
  for (size_t k = 0; k < qs.size(); ++k) {
    for (size_t i = 0; i < N; ++i) in_range = in_range && m1[k * N + i] < qs[k];
  }
  check(m1 == m2, "expand_mask is deterministic");
  check(in_range, "mask values are below their modulus");
  check(m1 != m3 && m1 != m4 && m3 != m4, "rows and streams give different masks");
  {
    // Limb k of (stream, row) is ChaCha20 with nonce (stream, row, k).
    bool same = true;
    for (size_t k = 0; k < qs.size(); ++k) {
      utils::SecureRng::Nonce nonce{};
      nonce[0] = static_cast<uint8_t>(wire::Stream::GswKey);
      nonce[8] = static_cast<uint8_t>(k);
      utils::SecureRng rng(seed, nonce);
      const unsigned width = static_cast<unsigned>(std::bit_width(qs[k] - 1));
      const uint64_t mask = width == 64 ? ~uint64_t{0} : ((uint64_t{1} << width) - 1);
      for (size_t i = 0; i < N;) {
        const uint64_t v = rng() & mask;
        if (v < qs[k]) same = same && v == m4[k * N + i++];
      }
    }
    check(same, "a mask is the rejection-sampled ChaCha20 keystream of its nonce");
  }

  // ---- query ----
  PirClient client(pir_params);
  wire::Seed query_seed{}, galois_seed{}, gsw_seed{};
  const RlweCt query = client.fast_generate_query(5, &query_seed);
  std::vector<uint8_t> query_blob;
  wire::serialize_query(pir_params, query_seed, query, query_blob);
  check(query_blob.size() == wire::query_bytes(pir_params) &&
            query_blob.size() == wire::SeedBytes + wire::packed_poly_bytes(pir_params),
        "query blob has its fixed size");
  {
    const RlweCt back = wire::deserialize_query(pir_params, query_blob.data(), query_blob.size());
    check(back.c0 == query.c0 && back.c1 == query.c1 && !back.ntt_form, "query round trip");
  }
  {
    wire::Seed other{};
    const RlweCt q2 = client.fast_generate_query(5, &other);
    check(other != query_seed && q2.c1 != query.c1, "every query has a fresh seed");
  }

  // ---- Galois keys ----
  const bvks::BvGaloisKeys galois = client.create_bv_galois_keys(&galois_seed);
  std::vector<uint8_t> galois_blob;
  wire::serialize_galois_keys(pir_params, galois_seed, galois, galois_blob);
  check(galois_blob.size() == wire::galois_keys_bytes(pir_params), "Galois key blob has its fixed size");
  {
    const bvks::BvGaloisKeys back =
        wire::deserialize_galois_keys(pir_params, galois_blob.data(), galois_blob.size());
    bool same = back.keys.size() == galois.keys.size();
    for (size_t i = 0; same && i < galois.keys.size(); ++i) {
      same = back.keys[i].galois_k == galois.keys[i].galois_k &&
             back.keys[i].cts.size() == galois.keys[i].cts.size();
      for (size_t j = 0; same && j < galois.keys[i].cts.size(); ++j) {
        same = back.keys[i].cts[j].a == galois.keys[i].cts[j].a &&
               back.keys[i].cts[j].b == galois.keys[i].cts[j].b;
      }
    }
    check(same, "Galois keys round trip");
  }

  // ---- RGSW key ----
  const GSWCt gsw = client.generate_gsw_from_key(&gsw_seed);
  std::vector<uint8_t> gsw_blob;
  wire::serialize_gsw_key(pir_params, gsw_seed, gsw, gsw_blob);
  check(gsw_blob.size() == wire::gsw_key_bytes(pir_params), "RGSW key blob has its fixed size");
  check(wire::deserialize_gsw_key(pir_params, gsw_blob.data(), gsw_blob.size()) == gsw,
        "RGSW key round trip");

  // ---- malformed blobs ----
  check(rejects([&] { wire::deserialize_query(pir_params, query_blob.data(), query_blob.size() - 1); }),
        "a short query is rejected");
  {
    std::vector<uint8_t> longer = query_blob;
    longer.push_back(0);
    check(rejects([&] { wire::deserialize_query(pir_params, longer.data(), longer.size()); }),
          "a long query is rejected");
  }
  {
    // All ones in the first coefficient: 2^width - 1 is not below the modulus.
    std::vector<uint8_t> bad = query_blob;
    for (size_t i = 0; i < 8; ++i) bad[wire::SeedBytes + i] = 0xff;
    check(rejects([&] { wire::deserialize_query(pir_params, bad.data(), bad.size()); }),
          "a query coefficient not below the modulus is rejected");
    bad = galois_blob;
    for (size_t i = 0; i < 8; ++i) bad[bad.size() - 1 - i] = 0xff;
    check(rejects([&] { wire::deserialize_galois_keys(pir_params, bad.data(), bad.size()); }),
          "a Galois key coefficient not below the modulus is rejected");
    bad = gsw_blob;
    for (size_t i = 0; i < 8; ++i) bad[wire::SeedBytes + i] = 0xff;
    check(rejects([&] { wire::deserialize_gsw_key(pir_params, bad.data(), bad.size()); }),
          "an RGSW key coefficient not below the modulus is rejected");
  }
  check(rejects([&] { wire::deserialize_galois_keys(pir_params, gsw_blob.data(), gsw_blob.size()); }) &&
            rejects([&] { wire::deserialize_gsw_key(pir_params, query_blob.data(), query_blob.size()); }),
        "a blob of another kind is rejected by its length");

  BENCH_PRINT("query " << query_blob.size() << " B, Galois keys " << galois_blob.size()
              << " B, RGSW key " << gsw_blob.size() << " B, response "
              << pir_params.get_response_bytes() << " B");
  BENCH_PRINT("Passed " << passed << "/" << total << " checks");
  if (passed == total) {
    std::cout << color_green() << "Success!" << color_reset() << std::endl;
  } else {
    std::cout << color_red() << "Failure!" << color_reset() << std::endl;
  }
}
