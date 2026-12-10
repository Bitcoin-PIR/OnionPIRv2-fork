#include "tests.h"
#include "bv_keyswitch.h"

#include <algorithm>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

// Run a full PIR round-trip on a freshly-shaped `PirParams`, assert the
// expected `(fst_dim_sz, num_dims)` shape, and verify every probed index
// decrypts back to the stored plaintext.
void run_shaped_db_e2e(size_t requested_num_pt, size_t want_fst, size_t want_nd) {
  PirParams pir_params(requested_num_pt);
  const size_t want_other = (requested_num_pt - 1) / want_fst + 1;
  const size_t want_num_pt = want_fst * want_other;

  if (pir_params.get_num_pt()       != want_num_pt ||
      pir_params.get_fst_dim_sz()   != want_fst ||
      pir_params.get_num_dims()     != want_nd ||
      pir_params.get_other_dim_sz() != want_other) {
    throw std::runtime_error(
        "shaped-DB mismatch for requested num_pt=" +
        std::to_string(requested_num_pt) + ": num_pt=" +
        std::to_string(pir_params.get_num_pt()) + " fst_dim_sz=" +
        std::to_string(pir_params.get_fst_dim_sz()) + " num_dims=" +
        std::to_string(pir_params.get_num_dims()) + " other_dim_sz=" +
        std::to_string(pir_params.get_other_dim_sz()));
  }

  const size_t n = pir_params.get_num_pt();
  BENCH_PRINT("--- end-to-end: " << requested_num_pt << " requested -> ("
              << want_fst << " x " << want_other << ", dims=" << want_nd << ") ---");

  std::vector<size_t> probes = {0, 1, requested_num_pt / 2, requested_num_pt - 1, n - 1};
  std::sort(probes.begin(), probes.end());
  probes.erase(std::unique(probes.begin(), probes.end()), probes.end());

  PirServer server(pir_params);
  server.gen_data(probes);

  PirClient client(pir_params);
  const size_t client_id = client.get_client_id();
  server.set_client_bv_galois_key(client_id, client.create_bv_galois_keys());
  server.set_client_gsw_key(client_id, client.generate_gsw_from_key());

  for (size_t idx : probes) {
    RlweCt query = client.fast_generate_query(idx);
    RlweCt response = server.make_query(client_id, query);

    std::stringstream resp_stream;
    server.save_resp_to_stream(response, resp_stream);
    RlweCt reconstructed = client.load_resp_from_stream(resp_stream);
    RlwePt got = client.decrypt_mod_q(reconstructed);

    RlwePt want = server.direct_get_original_plaintext(idx);
    if (!utils::plaintext_is_equal(got, want)) {
      throw std::runtime_error("shaped-DB PIR mismatch at index " +
                               std::to_string(idx) + " (num_pt=" +
                               std::to_string(n) + ")");
    }
    BENCH_PRINT("  index " << idx << ": correct");
  }
  BENCH_PRINT("end-to-end " << requested_num_pt << "-plaintext DB: PASS");
}

}  // namespace

void PirTest::test_db_shape() {
  print_func_name(__FUNCTION__);

  auto expect = [](size_t target, size_t l, size_t h,
                   size_t want_fst, size_t want_nd) {
    auto [fst, nd] = utils::calculate_db_shape(target, l, h);
    if (fst != want_fst || nd != want_nd) {
      throw std::runtime_error(
          "calculate_db_shape(" + std::to_string(target) + "," +
          std::to_string(l) + "," + std::to_string(h) + ") = {" +
          std::to_string(fst) + "," + std::to_string(nd) +
          "}, expected {" + std::to_string(want_fst) + "," +
          std::to_string(want_nd) + "}");
    }
  };

  // Very small tables remain exact single-dimension (no padding).
  expect(1,      5, 10, 1,   1);
  expect(16,     5, 10, 16,  1);
  expect(19,     7,  8, 19,  1);   // BitcoinPIR mainnet INDEX sibling table
  expect(40,     7,  8, 40,  1);

  // Medium and large tables fold along 16-aligned first dimensions when doing
  // so reduces total key-switch + selector-conversion + mux/INTT + matmul cost.
  expect(69,     7,  8, 16,  4);   // BitcoinPIR mainnet DATA sibling table
  expect(99,     7,  8, 32,  3);
  expect(256,    7,  8, 32,  4);
  expect(600,    7,  8, 48,  5);
  expect(4096,   5, 10, 64,  7);
  expect(4512,   7,  8, 80,  7);   // BitcoinPIR mainnet INDEX: 80 * 57 = 4560 (+1.1% padding)
  expect(16348,  7,  8, 128, 8);   // BitcoinPIR mainnet CHUNK: 128 * 128 = 16384
  expect(40000,  7,  8, 192, 9);
  expect(419430, 7,  8, 160, 13);

  // Larger multi-dim searches: assert every returned shape is valid and obeys
  // evaluate_other_dim's binary-tree invariant (2^(nd-2) < other_dim_sz <= 2^(nd-1)).
  auto check_valid = [](size_t target, size_t l, size_t h) {
    auto [fst, nd] = utils::calculate_db_shape(target, l, h);
    const size_t capacity = size_t{1} << h;
    const size_t other = (target - 1) / fst + 1;
    if (nd < 1)
      throw std::runtime_error("db_shape: num_dims < 1");
    if (fst + l * (nd - 1) > capacity)
      throw std::runtime_error("db_shape: useful_cnt exceeds 2^h");
    if (fst * other < target)
      throw std::runtime_error("db_shape: capacity below target");
    if (nd > 1 && (other <= (size_t{1} << (nd - 2)) || other > (size_t{1} << (nd - 1))))
      throw std::runtime_error("db_shape: other_dim_sz outside multiplexer tree level");
    BENCH_PRINT("calculate_db_shape(" << target << "," << l << "," << h
                << ") = {" << fst << "," << nd << "}");
  };
  check_valid(1000000, 5, 9);
  check_valid(1000000, 6, 8);
  BENCH_PRINT("calculate_db_shape unit checks: PASS");

  // End-to-end FHE round-trips on the active config:
  // 1) exact 1-D (19), 2) folded small table (69), 3) non-power-of-two 16-aligned multi-dim (1500).
  auto [fst19, nd19]     = utils::calculate_db_shape(19,   DBConsts::L_EP, DBConsts::TREE_HEIGHT);
  auto [fst69, nd69]     = utils::calculate_db_shape(69,   DBConsts::L_EP, DBConsts::TREE_HEIGHT);
  auto [fst1500, nd1500] = utils::calculate_db_shape(1500, DBConsts::L_EP, DBConsts::TREE_HEIGHT);
  run_shaped_db_e2e(19,   fst19,   nd19);
  run_shaped_db_e2e(69,   fst69,   nd69);
  run_shaped_db_e2e(1500, fst1500, nd1500);
}
