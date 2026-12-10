#pragma once
#include <cstddef>
#include <cstdint>
#include <array>

typedef unsigned __int128 uint128_t;

// ============================================================================
// Build-time configuration selector
// ============================================================================
// Override on the cmake/compile line with e.g.
//   -DACTIVE_CONFIG=CONFIG_N2048_K1
// ----------------------------------------------------------------------------
//
// Naming: CONFIG_N{poly_degree}_K{rns_limb_count}[_COMP]. Each config carries
// its own gadget lengths and PlainMod. Keep configs aligned with the run.py
// aliases.
//   CONFIG_N2048_K1        K=1, N=2048, log Q ≈ 60.
//   CONFIG_N2048_K1_COMP   K=1 composite split (q1*q2 ≈ 2^58, 29+29).
//   CONFIG_N2048_K2_MP     K=2, N=2048, log Q ≈ 58.
//   CONFIG_N4096_K2_MP     K=2, N=4096, log Q ≈ 120.
//   CONFIG_N4096_K1_COMP   K=1 composite split (q1*q2 < 2^60, 30+30), N=4096.
#define CONFIG_N2048_K1          0
#define CONFIG_N2048_K2_MP       1
#define CONFIG_N4096_K2_MP       2
// Composite first-dim split: q = q1*q2 (29+29). Pipeline sees a single ~58-bit
// modulus (single-mod K=1 paths are reused for everything), but the first-dim
// matmul splits each NTT coefficient into (mod q1, mod q2) for 32x32->64
// multiplies.
#define CONFIG_N2048_K1_COMP     3
// Post-quantum candidate profiles:
//   CONFIG_N2048_K1_PQ     K=1, N=2048, log Q = 54, sigma = 3.19, PlainMod = 8 (1792 B).
//   CONFIG_N4096_K1_PQ     K=1, N=4096, log Q = 60, sigma = 3.19, PlainMod = 10 (4608 B).
//   CONFIG_N4096_K2_PQ     K=2, N=4096, log Q = 109 (54+55), sigma = 3.19, PlainMod = 16 (7680 B).
//   CONFIG_N4096_K2_PQ84   K=2, N=4096, log Q = 84 (42+42), sigma = 3.19, PlainMod = 16 (7680 B).
//   CONFIG_N4096_K2_PQ80   K=2, N=4096, log Q = 80 (40+40), sigma = 3.19, PlainMod = 16 (7680 B).
#define CONFIG_N2048_K1_PQ       4
#define CONFIG_N4096_K1_PQ       5
#define CONFIG_N4096_K2_PQ       6
#define CONFIG_N4096_K2_PQ84     7
#define CONFIG_N4096_K2_PQ80     8
// N=4096 with a 60-bit composite modulus (two 30-bit primes): the first
// dimension multiplies 32-bit residues, everything else sees one modulus.
//   log Q = 60, sigma = 3.19, PlainMod = 16 (15 bits per coefficient, 7680 B),
//   expansion tree of height 8 (first dimension 128).
#define CONFIG_N4096_K1_COMP     9
#ifndef ACTIVE_CONFIG
#define ACTIVE_CONFIG CONFIG_N4096_K1_COMP
#endif

namespace DBConsts {

  constexpr size_t DB_SIZE_MB = 3072;

#if ACTIVE_CONFIG >= CONFIG_N2048_K1_PQ
  // Discrete Gaussian std dev conforming to HomomorphicEncryption.org Security Standard (2018/2021).
  constexpr double NoiseStdDev = 3.19;
#else
  constexpr double NoiseStdDev = 2.55;  // matches Spiral & InsPIRe.
#endif

  // Cost-minimizing first-dimension shape policy (utils::calculate_db_shape).
  // Weights are microsecond-equivalent operation costs fitted across diverse
  // (fst_dim, other_dim) shapes on the reference x86_64 + Intel HEXL pipeline
  // (examples/stage_costs.rs):
  //   - key switch (query expansion):                1175 us
  //   - selector conversion ext. prod. (no INTT):     750 us
  //   - other-dim row (inter_to_cts 2xINTT+CRT + mux): 1410 us
  //   - first-dimension 32-bit inner product:           4 us / plaintext
  // Multi-dimension candidates step fst_dim_sz in multiples of 16 (64-byte
  // cache-line and 16-product SIMD/block alignment); 1-D databases use the
  // exact requested count when cheaper. Included in PirParams::id_string() so
  // any policy change invalidates cached derived tables.
  constexpr size_t SHAPE_FST_ALIGN = 16;
  constexpr size_t SHAPE_COST_KS   = 1175;
  constexpr size_t SHAPE_COST_CONV = 750;
  constexpr size_t SHAPE_COST_ROW  = 1410;
  constexpr size_t SHAPE_COST_PT   = 4;

  // Bits of room the signed gadget decomposition has above the modulus:
  // l digits of ceil(width / l) bits each cover l * ceil(width / l) bits.
  // Digits lie in [-B/2, B/2), so a value near +q/2 needs a carry out of the
  // top digit unless B^l >= 2q, that is unless this is at least 1. Without the
  // room the decomposition is off by B^l mod q. For the 60-bit prime
  // 2^60 - 16383 that is 16383, below the other noise; for the product of the
  // two 30-bit primes of CONFIG_N4096_K1_COMP it is about 2^47, and the
  // response decrypts wrongly.
  constexpr size_t gadget_carry_bits(size_t width, size_t l) {
    return l * ((width + l - 1) / l) - width;
  }

  // ==========================================================================
  // Per-config constants
  // ==========================================================================

#if ACTIVE_CONFIG == CONFIG_N2048_K1
  // Production-tested cell. K=1, log Q = 60.
  constexpr size_t PolyDegree   = 2048;
  constexpr size_t L_EP         = 5;
  constexpr size_t L_KEY        = 8;
  constexpr size_t L_KS         = 8;
  constexpr size_t TREE_HEIGHT  = 10;
  constexpr size_t PlainMod     = 14;
  constexpr size_t SmallQWidth  = 22;
  constexpr std::array<size_t, 1> RnsMods = {60};
  constexpr bool CompositeFirstDim = false;
  constexpr std::array<size_t, 2> FirstDimRNSMods = {0, 0};
  constexpr bool CenterPlaintext = false;

#elif ACTIVE_CONFIG == CONFIG_N2048_K1_COMP
  // K=1 composite: pipeline sees single q ≈ 2^58 (= q1*q2 with q1, q2 ~ 2^29).
  // First-dim matmul splits per-limb to hit the 32x32->64 fast path.
  constexpr size_t PolyDegree   = 2048;
  constexpr size_t L_EP         = 6;
  constexpr size_t L_KEY        = 10;
  constexpr size_t L_KS         = 8;
  constexpr size_t TREE_HEIGHT  = 10;
  constexpr size_t PlainMod     = 13;
  constexpr size_t SmallQWidth  = 22;
  // Logical (single) RNS view: rns_mods_ holds {q1*q2}, ~58 bits. The 58 here
  // is the bit width passed to inter_coeff_t / db_coeff_t selectors; actual
  // modulus is computed in PirParams::init_composite_rns.
  constexpr std::array<size_t, 1> RnsMods = {58};
  constexpr bool CompositeFirstDim = true;
  constexpr std::array<size_t, 2> FirstDimRNSMods = {29, 29};
  constexpr bool CenterPlaintext = false;

#elif ACTIVE_CONFIG == CONFIG_N2048_K2_MP
  // K=2, N=2048. Single CRT-composed gadget of base B = 2^(58/l).
  constexpr size_t PolyDegree   = 2048;
  constexpr size_t L_EP         = 5;
  constexpr size_t L_KEY        = 8;
  constexpr size_t L_KS         = 8;
  constexpr size_t TREE_HEIGHT  = 10;
  constexpr size_t PlainMod     = 10;
  constexpr size_t SmallQWidth  = 22;
  constexpr std::array<size_t, 2> RnsMods = {29, 29};
  constexpr bool CompositeFirstDim = false;
  constexpr std::array<size_t, 2> FirstDimRNSMods = {0, 0};
  constexpr bool CenterPlaintext = false;

#elif ACTIVE_CONFIG == CONFIG_N4096_K2_MP
  // K=2 at N=4096. Total log Q ≈ 120 — fits in uint128 (MP gadget). With
  // max_ct_mod_width = 60 the matmul takes the uint64→uint128 scalar path
  // (AVX-512 fast path requires uint32→uint64).
  constexpr size_t PolyDegree   = 4096;
  constexpr size_t L_EP         = 5;
  constexpr size_t L_KEY        = 8;
  constexpr size_t L_KS         = 8;
  constexpr size_t TREE_HEIGHT  = 10;
  constexpr size_t PlainMod     = 40;
  constexpr size_t SmallQWidth  = 50;
  constexpr std::array<size_t, 2> RnsMods = {60, 60};
  constexpr bool CompositeFirstDim = false;
  constexpr std::array<size_t, 2> FirstDimRNSMods = {0, 0};
  constexpr bool CenterPlaintext = false;

#elif ACTIVE_CONFIG == CONFIG_N2048_K1_PQ
  // Candidate A: 128-bit HE Std boundary at N=2048 with sigma=3.19 (log Q = 54).
  // PlainMod=14 fails noise budget; PlainMod=8 (1792B) leaves ~2 bits at 512MB.
  constexpr size_t PolyDegree   = 2048;
  constexpr size_t L_EP         = 5;
  constexpr size_t L_KEY        = 8;
  constexpr size_t L_KS         = 8;
  constexpr size_t TREE_HEIGHT  = 10;
  constexpr size_t PlainMod     = 8;
  constexpr size_t SmallQWidth  = 20;
  constexpr std::array<size_t, 1> RnsMods = {54};
  constexpr bool CompositeFirstDim = false;
  constexpr std::array<size_t, 2> FirstDimRNSMods = {0, 0};
  constexpr bool CenterPlaintext = false;

#elif ACTIVE_CONFIG == CONFIG_N4096_K1_PQ
  // Candidate B: K=1 at N=4096 with log Q = 60, sigma = 3.19 (>185b PQ Core-SVP).
  // PlainMod=14/16 fail noise budget; PlainMod=10 (4608B) leaves ~3 bits at 512MB.
  constexpr size_t PolyDegree   = 4096;
  constexpr size_t L_EP         = 5;
  constexpr size_t L_KEY        = 8;
  constexpr size_t L_KS         = 8;
  constexpr size_t TREE_HEIGHT  = 10;
  constexpr size_t PlainMod     = 10;
  constexpr size_t SmallQWidth  = 22;
  constexpr std::array<size_t, 1> RnsMods = {60};
  constexpr bool CompositeFirstDim = false;
  constexpr std::array<size_t, 2> FirstDimRNSMods = {0, 0};
  constexpr bool CenterPlaintext = false;

#elif ACTIVE_CONFIG == CONFIG_N4096_K2_PQ
  // Candidate C: K=2 at N=4096 with log Q = 109 (54+55), sigma = 3.19
  // (HE Standard v1.1 128-bit classical boundary; PlainMod=16 -> 7680B, ~27b budget).
  constexpr size_t PolyDegree   = 4096;
  constexpr size_t L_EP         = 5;
  constexpr size_t L_KEY        = 8;
  constexpr size_t L_KS         = 8;
  constexpr size_t TREE_HEIGHT  = 10;
  constexpr size_t PlainMod     = 16;
  constexpr size_t SmallQWidth  = 50;
  constexpr std::array<size_t, 2> RnsMods = {54, 55};
  constexpr bool CompositeFirstDim = false;
  constexpr std::array<size_t, 2> FirstDimRNSMods = {0, 0};
  constexpr bool CenterPlaintext = false;

#elif ACTIVE_CONFIG == CONFIG_N4096_K2_PQ84
  // Candidate D1: K=2 at N=4096 with log Q = 84 (42+42), sigma = 3.19
  // (>=122b PQ Core-SVP; PlainMod=16 -> 7680B, ~12b noise budget at 512MB).
  constexpr size_t PolyDegree   = 4096;
  constexpr size_t L_EP         = 5;
  constexpr size_t L_KEY        = 8;
  constexpr size_t L_KS         = 8;
  constexpr size_t TREE_HEIGHT  = 10;
  constexpr size_t PlainMod     = 16;
  constexpr size_t SmallQWidth  = 40;
  constexpr std::array<size_t, 2> RnsMods = {42, 42};
  constexpr bool CompositeFirstDim = false;
  constexpr std::array<size_t, 2> FirstDimRNSMods = {0, 0};
  constexpr bool CenterPlaintext = false;

#elif ACTIVE_CONFIG == CONFIG_N4096_K2_PQ80
  // Candidate D2: K=2 at N=4096 with log Q = 80 (40+40), sigma = 3.19
  // (>=127-131b PQ Core-SVP; PlainMod=16 -> 7680B, ~9-10b noise budget at 512MB).
  constexpr size_t PolyDegree   = 4096;
  constexpr size_t L_EP         = 5;
  constexpr size_t L_KEY        = 8;
  constexpr size_t L_KS         = 8;
  constexpr size_t TREE_HEIGHT  = 10;
  constexpr size_t PlainMod     = 16;
  constexpr size_t SmallQWidth  = 38;
  constexpr std::array<size_t, 2> RnsMods = {40, 40};
  constexpr bool CompositeFirstDim = false;
  constexpr std::array<size_t, 2> FirstDimRNSMods = {0, 0};
  constexpr bool CenterPlaintext = false;

#elif ACTIVE_CONFIG == CONFIG_N4096_K1_COMP
  // N=4096, q = q1*q2 with two 30-bit primes, sigma = 3.19.
  //   L_EP = L_KEY = 7: 7 digits of 9 bits cover 63 bits, 3 above the modulus.
  //   L_KS = 13: digits of 60/13 + 1 = 5 bits.
  //   TREE_HEIGHT = 8: first dimension 128. The expansion and the first
  //   dimension add less noise than with 10, and the expansion visits about a
  //   third of the nodes.
  //   SmallQWidth = 24: log t + 9 bits kept in the response.
  constexpr size_t PolyDegree   = 4096;
  constexpr size_t L_EP         = 7;
  constexpr size_t L_KEY        = 7;
  constexpr size_t L_KS         = 13;
  constexpr size_t TREE_HEIGHT  = 8;
  constexpr size_t PlainMod     = 16;
  constexpr size_t SmallQWidth  = 24;
  constexpr std::array<size_t, 1> RnsMods = {60};
  constexpr bool CompositeFirstDim = true;
  constexpr std::array<size_t, 2> FirstDimRNSMods = {30, 30};
  constexpr bool CenterPlaintext = true;

#else
  #error "Unknown ACTIVE_CONFIG"
#endif

  // CenterPlaintext: store each plaintext coefficient v in [0, t) as its
  // centred representative (v - t when v > t/2) before the NTT. The first
  // dimension multiplies the query noise by the plaintext, so the smaller
  // magnitudes halve that noise; the decrypted value mod t is the same. It
  // changes the preprocessed table, so configurations with deployed tables
  // keep it off.


  // Max bit-width among ciphertext moduli.
  constexpr size_t max_ct_mod_width() {
    size_t w = 0;
    for (size_t i = 0; i < RnsMods.size(); i++)
      if (RnsMods[i] > w) w = RnsMods[i];
    return w;
  }

  // The MP gadget path uses 128-bit multi-precision integers per coefficient
  // (compose_rns_to_mp / decompose_mp_to_rns in gsw.cpp). That works for K ≤ 2
  // and total log Q ≤ 128 bits.
  static_assert(RnsMods.size() <= 2,
                "Only K ≤ 2 is supported by the MP gadget.");

  // Composite split is only meaningful for the single-mod (K=1) view.
  static_assert(!CompositeFirstDim || RnsMods.size() == 1,
                "CompositeFirstDim requires a single composite ct modulus");

  // The two limbs of a composite modulus must fit the 32-bit first-dimension
  // kernels, and their product must be the modulus the rest of the pipeline
  // sees.
  static_assert(!CompositeFirstDim ||
                    (FirstDimRNSMods[0] <= 32 && FirstDimRNSMods[1] <= 32 &&
                     FirstDimRNSMods[0] + FirstDimRNSMods[1] == RnsMods[0]),
                "FirstDimRNSMods must be two limbs of at most 32 bits that add up to RnsMods[0]");

  // Any single-modulus (K=1) signed decomposition needs at least one carry bit
  // above the modulus (see gadget_carry_bits). The key-switching base,
  // floor(width / L_KS) + 1 bits, always has it.
  static_assert(RnsMods.size() != 1 ||
                    (gadget_carry_bits(RnsMods[0], L_EP) >= 1 &&
                     gadget_carry_bits(RnsMods[0], L_KEY) >= 1),
                "L_EP and L_KEY must leave a carry bit above a K=1 modulus");

  // Stack buffers of the decompositions (gsw.cpp, bv_keyswitch.cpp).
  constexpr size_t MaxGadgetLen = 16;
  static_assert(L_EP <= MaxGadgetLen && L_KEY <= MaxGadgetLen && L_KS <= MaxGadgetLen,
                "gadget lengths above MaxGadgetLen overflow the digit buffers");

  // Centring is implemented for the single-modulus paths only.
  static_assert(!CenterPlaintext || RnsMods.size() == 1,
                "CenterPlaintext requires a single ct modulus");

} // namespace DBConsts

// ============================================================================
// Per-coefficient storage and accumulator types
// ============================================================================
// db_coeff_t: type for each NTT coefficient stored in the aligned database.
//   ≤32-bit moduli → uint32_t,  >32-bit → uint64_t.
using db_coeff_t = std::conditional_t<DBConsts::max_ct_mod_width() <= 32,
                                      uint32_t, uint64_t>;

// inter_coeff_t: accumulator for first-dimension matrix multiply & gadget
// arithmetic. Must be wide enough for fst_dim_sz × (db_coeff_t × db_coeff_t)
// sums.
//   ≤32-bit moduli → uint64_t,  >32-bit → uint128_t.
using inter_coeff_t = std::conditional_t<DBConsts::max_ct_mod_width() <= 32,
                                         uint64_t, uint128_t>;
