#include "tests.h"

#include <algorithm>
#include <numeric>
#include <random>
#include <sstream>

// One database held four ways: pushed into a server, borrowed from a saved
// blob, and as a shared store behind an identity and behind a permuted index
// table. The same query must give the same response ciphertext on all of
// them, through make_query and through the batch path (prepare_query,
// shared_first_dim_levels, finish_query), and it must decrypt to the data.
void PirTest::test_shared_store() {
  print_func_name(__FUNCTION__);
  constexpr size_t N = DBConsts::PolyDegree;
  PirParams pir_params(1000);
  const size_t num_pt = pir_params.get_num_pt();
  const size_t levels = pir_params.get_coeff_val_cnt();
  const uint64_t t = pir_params.get_plain_mod();
  BENCH_PRINT("num_pt = " << num_pt << ", fst_dim_sz = " << pir_params.get_fst_dim_sz()
              << ", num_dims = " << pir_params.get_num_dims());
  size_t passed = 0, total = 0;
  auto check = [&](bool ok, const std::string &what) {
    ++total;
    passed += ok ? 1 : 0;
    BENCH_PRINT((ok ? "ok     " : "WRONG  ") << what);
  };

  std::mt19937_64 rng(20261210);
  std::vector<uint64_t> plain(num_pt * N);
  for (uint64_t &v : plain) v = rng() % t;
  // Extremes of the plaintext range in the first plaintext.
  plain[0] = 0;
  plain[1] = t - 1;
  plain[2] = t / 2;
  plain[3] = t / 2 + 1;

  PirServer direct(pir_params);
  direct.push_plaintexts(plain.data(), num_pt, 0);

  std::vector<uint8_t> blob(direct.db_blob_size());
  direct.save_db_to_buffer(blob.data(), blob.size());
  PirServer borrowed(pir_params);
  check(borrowed.load_db_from_borrowed(blob.data(), blob.size()), "a saved blob loads");

  // Shared store 1: entry i is plaintext i, written in one call.
  std::vector<db_coeff_t> store_identity(levels * num_pt);
  PirServer::ntt_into_shared_store(pir_params, plain.data(), num_pt, 0,
                                   store_identity.data(), num_pt);
  std::vector<uint32_t> identity(num_pt);
  std::iota(identity.begin(), identity.end(), 0);
  PirServer shared_identity(pir_params);
  shared_identity.set_shared_database(store_identity.data(), num_pt, identity.data(), num_pt);

  // Shared store 2: more entries than plaintexts, in shuffled positions,
  // written one entry at a time.
  const size_t entries = num_pt + 37;
  std::vector<uint32_t> positions(entries);
  std::iota(positions.begin(), positions.end(), 0);
  std::shuffle(positions.begin(), positions.end(), rng);
  positions.resize(num_pt);
  std::vector<db_coeff_t> store_shuffled(levels * entries);
  for (size_t pt = 0; pt < num_pt; ++pt) {
    PirServer::ntt_into_shared_store(pir_params, plain.data() + pt * N, 1, positions[pt],
                                     store_shuffled.data(), entries);
  }
  PirServer shared_shuffled(pir_params);
  shared_shuffled.set_shared_database(store_shuffled.data(), entries, positions.data(), num_pt);

  {
    bool threw = false;
    std::vector<uint32_t> bad = identity;
    bad[num_pt / 2] = static_cast<uint32_t>(num_pt);
    PirServer s(pir_params);
    try {
      s.set_shared_database(store_identity.data(), num_pt, bad.data(), num_pt);
    } catch (const std::invalid_argument &) {
      threw = true;
    }
    check(threw, "an index table entry beyond the store is rejected");
  }

  PirClient client(pir_params);
  const size_t client_id = client.get_client_id();
  const bvks::BvGaloisKeys galois = client.create_bv_galois_keys();
  const GSWCt gsw = client.generate_gsw_from_key();
  PirServer *all[] = {&direct, &borrowed, &shared_identity, &shared_shuffled};
  for (PirServer *s : all) {
    s->set_client_bv_galois_key(client_id, galois);
    s->set_client_gsw_key(client_id, gsw);
  }

  auto same_ct = [](const RlweCt &a, const RlweCt &b) { return a.c0 == b.c0 && a.c1 == b.c1; };
  for (size_t idx : {size_t{0}, size_t{1}, num_pt / 2 + 3, num_pt - 1}) {
    const RlweCt query = client.fast_generate_query(idx);
    std::vector<RlweCt> responses;
    for (PirServer *s : all) {
      RlweCt q = query;
      responses.push_back(s->make_query(client_id, q));
    }

    // Batch path, the level range split in two calls.
    PirServer *servers[] = {&shared_identity, &shared_shuffled};
    PirServer::PreparedQuery prepared[2];
    for (size_t i = 0; i < 2; ++i) {
      RlweCt q = query;
      servers[i]->prepare_query(client_id, q, prepared[i]);
    }
    const PirServer::PreparedQuery *prepared_ptrs[] = {&prepared[0], &prepared[1]};
    PirServer::shared_first_dim_levels(servers, prepared_ptrs, 2, 0, levels / 3);
    PirServer::shared_first_dim_levels(servers, prepared_ptrs, 2, levels / 3, levels);
    for (size_t i = 0; i < 2; ++i) responses.push_back(servers[i]->finish_query(prepared[i]));

    bool all_same = true;
    for (const RlweCt &r : responses) all_same = all_same && same_ct(r, responses[0]);
    check(all_same, "index " + std::to_string(idx) + ": six identical responses");

    std::stringstream stream;
    direct.save_resp_to_stream(responses[0], stream);
    const RlwePt got = client.decrypt_mod_q(client.load_resp_from_stream(stream));
    const bool correct = got.data.size() == N &&
                         std::equal(got.data.begin(), got.data.end(), plain.begin() + idx * N);
    check(correct, "index " + std::to_string(idx) + ": decrypts to the pushed plaintext");
  }

  BENCH_PRINT("Passed " << passed << "/" << total << " checks");
  if (passed == total) {
    std::cout << color_green() << "Success!" << color_reset() << std::endl;
  } else {
    std::cout << color_red() << "Failure!" << color_reset() << std::endl;
  }
}
