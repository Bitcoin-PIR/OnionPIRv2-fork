// OnionPIRv2 C-ABI implementation. See src/includes/onion_ffi.h for contracts.
//
// Wire format
// -----------
// All multi-byte integers are little-endian (matches every target arch we
// build for: x86_64, AArch64, WASM).
//
//   Query, Galois keys, RGSW key: seeded and bit-packed, see wire.h. Their
//     sizes are fixed by the parameter set (onion_wire_sizes).
//
//   Plaintext (RlwePt blob returned to client):
//     [u32 N][u64 coeff_i for i in 0..N]
//
//   Secret key (never sent to a server):
//     [u32 word_count][u64 sk_words[...]]
//
//   Server response: upstream's existing bit-packed stream
//     (PirServer::save_resp_to_stream / PirClient::load_resp_from_stream).

#include "onion_ffi.h"

#include "pir.h"
#include "client.h"
#include "server.h"
#include "shared_key_store.h"
#include "bv_keyswitch.h"
#include "gsw.h"
#include "rlwe.h"
#include "database_constants.h"
#include "wire.h"
#ifndef __EMSCRIPTEN__
#  include "query_queue.h"
#endif

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

// ============================================================================
//   Buffer helpers
// ============================================================================

namespace {

OnionBuf make_buf(size_t len) {
    OnionBuf b{nullptr, 0};
    if (len == 0) return b;
    b.data = static_cast<uint8_t *>(std::malloc(len));
    if (!b.data) return OnionBuf{nullptr, 0};
    b.len = len;
    return b;
}

OnionBuf vec_to_buf(const std::vector<uint8_t> &v) {
    OnionBuf b = make_buf(v.size());
    if (b.data && b.len) std::memcpy(b.data, v.data(), b.len);
    return b;
}

// Tiny LE serializer
struct Writer {
    std::vector<uint8_t> &out;
    explicit Writer(std::vector<uint8_t> &dst) : out(dst) {}
    void u32(uint32_t v) {
        out.push_back(static_cast<uint8_t>(v & 0xff));
        out.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
        out.push_back(static_cast<uint8_t>((v >> 16) & 0xff));
        out.push_back(static_cast<uint8_t>((v >> 24) & 0xff));
    }
    void u64_array(const uint64_t *data, size_t n) {
        const size_t bytes = n * sizeof(uint64_t);
        const size_t base = out.size();
        out.resize(base + bytes);
        std::memcpy(out.data() + base, data, bytes);
    }
};

struct Reader {
    const uint8_t *p;
    const uint8_t *end;
    Reader(const uint8_t *data, size_t len) : p(data), end(data + len) {}
    bool has(size_t n) const { return static_cast<size_t>(end - p) >= n; }
    uint32_t u32() {
        if (!has(4)) throw std::runtime_error("ffi: short read (u32)");
        uint32_t v = static_cast<uint32_t>(p[0]) |
                     (static_cast<uint32_t>(p[1]) << 8) |
                     (static_cast<uint32_t>(p[2]) << 16) |
                     (static_cast<uint32_t>(p[3]) << 24);
        p += 4;
        return v;
    }
    void u64_array(uint64_t *dst, size_t n) {
        const size_t bytes = n * sizeof(uint64_t);
        if (!has(bytes)) throw std::runtime_error("ffi: short read (u64 array)");
        std::memcpy(dst, p, bytes);
        p += bytes;
    }
};

// ============================================================================
//   (De)serialization
// ============================================================================

// Reject an implausibly large count up front, so that a malformed blob fails
// with an immediate throw instead of a huge allocation.
void check_count(uint32_t value, uint32_t cap, const char *what) {
    if (value > cap) {
        throw std::runtime_error(std::string("ffi deserialize: implausible ")
                                 + what + " (" + std::to_string(value) + ")");
    }
}
// The secret key word count is N*K — well under 2^20.
constexpr uint32_t kMaxPoly  = 1u << 20;

void serialize_plaintext(const RlwePt &pt, std::vector<uint8_t> &out) {
    Writer w(out);
    w.u32(static_cast<uint32_t>(pt.data.size()));
    w.u64_array(pt.data.data(), pt.data.size());
}

void serialize_secret_key(const RlweSk &sk, std::vector<uint8_t> &out) {
    Writer w(out);
    w.u32(static_cast<uint32_t>(sk.data.size()));
    w.u64_array(sk.data.data(), sk.data.size());
}

RlweSk deserialize_secret_key(const uint8_t *data, size_t len) {
    Reader r(data, len);
    const uint32_t n = r.u32();
    check_count(n, kMaxPoly, "secret key word count");
    RlweSk sk;
    sk.data.assign(n, 0);
    r.u64_array(sk.data.data(), n);
    return sk;
}

// ============================================================================
//   Opaque handle types
// ============================================================================

// Parameters for the calls that have no client or server handle. Wire formats
// and NTT tables depend on the moduli only, not on the database shape.
const PirParams &shapeless_params() {
    static const PirParams params(1);
    return params;
}

}  // namespace

// PirParams's default ctor reads num_pt_ from DBConsts::DB_SIZE_MB / pt_size,
// so we keep the "0 = compiled-in default" semantics by simply using the
// default ctor when num_entries == 0. (The current upstream PirParams takes
// no num_entries argument — the database size is set at compile time.)
struct OnionPirClient_t {
    PirParams params;
    PirClient inner;
    bool keys_built = false;
    bvks::BvGaloisKeys galois_cache;
    wire::Seed galois_seed{};
    GSWCt gsw_cache;
    wire::Seed gsw_seed{};
    // num_entries == 0 → compile-time default; any non-zero value
    // right-sizes this client's PirParams for that many plaintexts. The
    // client's params must match the server's it talks to (the query's
    // fst_dim_sz / num_dims are encoded in the wire bytes).
    explicit OnionPirClient_t(size_t num_entries)
        : params(num_entries), inner(params) {}
    OnionPirClient_t(size_t num_entries, size_t client_id, RlweSk sk)
        : params(num_entries), inner(params, client_id, std::move(sk)) {}
};

struct OnionPirServer_t {
    PirParams params;
    PirServer inner;
    explicit OnionPirServer_t(size_t num_entries)
        : params(num_entries), inner(params) {}
};

// ============================================================================
//   C ABI
// ============================================================================

extern "C" void onion_free_buf(OnionBuf buf) {
    std::free(buf.data);
}

extern "C" OnionPirParamsInfo onion_params_info(uint64_t num_entries) {
    // Constructs a transient PirParams shaped for `num_entries` plaintexts
    // (0 = compile-time default) so callers can preview the exact shape
    // they'll get from onion_server_new / onion_client_new with the same
    // argument. Note that calculate_db_shape rounds num_entries up to a
    // matmul-friendly value, so the returned num_plaintexts may exceed
    // what was requested.
    PirParams p(static_cast<size_t>(num_entries));
    OnionPirParamsInfo info{};
    info.num_entries      = static_cast<uint64_t>(p.get_num_pt()); // one entry per plaintext for now
    info.entry_size       = static_cast<uint64_t>(p.get_pt_size());
    info.num_plaintexts   = static_cast<uint64_t>(p.get_num_pt());
    info.fst_dim_sz       = static_cast<uint64_t>(p.get_fst_dim_sz());
    info.other_dim_sz     = static_cast<uint64_t>(p.get_num_pt() / p.get_fst_dim_sz());
    info.poly_degree      = static_cast<uint64_t>(DBConsts::PolyDegree);
    info.rns_mod_count    = static_cast<uint64_t>(p.K());
    info.coeff_val_cnt    = static_cast<uint64_t>(DBConsts::PolyDegree) * p.K();
    info.db_size_mb       = p.get_DBSize_MB();          // pre-NTT byte budget
    info.physical_size_mb = p.get_physical_storage_MB(); // actual on-disk size (post-NTT, level-major)
    return info;
}

extern "C" OnionBuf onion_params_id(void) {
    try {
        const std::string id = shapeless_params().id_string();
        return vec_to_buf(std::vector<uint8_t>(id.begin(), id.end()));
    } catch (...) {
        return OnionBuf{nullptr, 0};
    }
}

extern "C" OnionWireSizes onion_wire_sizes(void) {
    OnionWireSizes sizes{};
    try {
        const PirParams &p = shapeless_params();
        sizes.query_bytes       = static_cast<uint64_t>(wire::query_bytes(p));
        sizes.galois_keys_bytes = static_cast<uint64_t>(wire::galois_keys_bytes(p));
        sizes.gsw_key_bytes     = static_cast<uint64_t>(wire::gsw_key_bytes(p));
        sizes.response_bytes    = static_cast<uint64_t>(p.get_response_bytes());
    } catch (...) {
    }
    return sizes;
}

// ----------------------------------------------------------------------------
// Client
// ----------------------------------------------------------------------------

extern "C" OnionClientHandle onion_client_new(uint64_t num_entries) {
    try {
        return new OnionPirClient_t(static_cast<size_t>(num_entries));
    } catch (...) {
        return nullptr;
    }
}

extern "C" void onion_client_free(OnionClientHandle h) {
    delete static_cast<OnionPirClient_t *>(h);
}

extern "C" uint64_t onion_client_id(OnionClientHandle h) {
    auto *c = static_cast<OnionPirClient_t *>(h);
    return c ? static_cast<uint64_t>(c->inner.get_client_id()) : 0;
}

extern "C" OnionClientHandle onion_client_new_from_sk(uint64_t num_entries,
                                                      uint64_t client_id,
                                                      const uint8_t *sk_data,
                                                      size_t sk_len) {
    if (!sk_data) return nullptr;
    try {
        RlweSk sk = deserialize_secret_key(sk_data, sk_len);
        return new OnionPirClient_t(static_cast<size_t>(num_entries),
                                    static_cast<size_t>(client_id),
                                    std::move(sk));
    } catch (...) {
        return nullptr;
    }
}

extern "C" OnionBuf onion_client_export_secret_key(OnionClientHandle h) {
    auto *c = static_cast<OnionPirClient_t *>(h);
    if (!c) return OnionBuf{nullptr, 0};
    try {
        std::vector<uint8_t> bytes;
        serialize_secret_key(c->inner.get_secret_key(), bytes);
        return vec_to_buf(bytes);
    } catch (...) {
        return OnionBuf{nullptr, 0};
    }
}

static void build_client_keys_once(OnionPirClient_t *c) {
    if (c->keys_built) return;
    c->galois_cache = c->inner.create_bv_galois_keys(&c->galois_seed);
    c->gsw_cache    = c->inner.generate_gsw_from_key(&c->gsw_seed);
    c->keys_built = true;
}

extern "C" OnionBuf onion_client_galois_keys(OnionClientHandle h) {
    auto *c = static_cast<OnionPirClient_t *>(h);
    if (!c) return OnionBuf{nullptr, 0};
    try {
        build_client_keys_once(c);
        std::vector<uint8_t> bytes;
        wire::serialize_galois_keys(c->params, c->galois_seed, c->galois_cache, bytes);
        return vec_to_buf(bytes);
    } catch (...) {
        return OnionBuf{nullptr, 0};
    }
}

extern "C" OnionBuf onion_client_gsw_key(OnionClientHandle h) {
    auto *c = static_cast<OnionPirClient_t *>(h);
    if (!c) return OnionBuf{nullptr, 0};
    try {
        build_client_keys_once(c);
        std::vector<uint8_t> bytes;
        wire::serialize_gsw_key(c->params, c->gsw_seed, c->gsw_cache, bytes);
        return vec_to_buf(bytes);
    } catch (...) {
        return OnionBuf{nullptr, 0};
    }
}

extern "C" OnionBuf onion_client_generate_query(OnionClientHandle h, uint64_t pt_idx) {
    auto *c = static_cast<OnionPirClient_t *>(h);
    if (!c) return OnionBuf{nullptr, 0};
    try {
        wire::Seed seed;
        RlweCt q = c->inner.fast_generate_query(static_cast<size_t>(pt_idx), &seed);
        std::vector<uint8_t> bytes;
        wire::serialize_query(c->params, seed, q, bytes);
        return vec_to_buf(bytes);
    } catch (...) {
        return OnionBuf{nullptr, 0};
    }
}

extern "C" OnionBuf onion_client_decrypt_response(OnionClientHandle h,
                                                  const uint8_t *response,
                                                  size_t response_len) {
    auto *c = static_cast<OnionPirClient_t *>(h);
    if (!c) return OnionBuf{nullptr, 0};
    try {
        // The response wire format is the bit-packed stream produced by
        // PirServer::save_resp_to_stream — feed it back through the matching
        // load_resp_from_stream.
        std::stringstream ss;
        ss.write(reinterpret_cast<const char *>(response), response_len);
        ss.seekg(0);
        RlweCt reconstructed = c->inner.load_resp_from_stream(ss);
        RlwePt pt = c->inner.decrypt_mod_q(reconstructed);
        std::vector<uint8_t> bytes;
        serialize_plaintext(pt, bytes);
        return vec_to_buf(bytes);
    } catch (...) {
        return OnionBuf{nullptr, 0};
    }
}

// ----------------------------------------------------------------------------
// Server
// ----------------------------------------------------------------------------

extern "C" OnionServerHandle onion_server_new(uint64_t num_entries) {
    try {
        return new OnionPirServer_t(static_cast<size_t>(num_entries));
    } catch (...) {
        return nullptr;
    }
}

extern "C" void onion_server_free(OnionServerHandle h) {
    delete static_cast<OnionPirServer_t *>(h);
}

extern "C" void onion_server_gen_data(OnionServerHandle h,
                                      const uint64_t *record_indices,
                                      size_t num_indices) {
    auto *s = static_cast<OnionPirServer_t *>(h);
    if (!s) return;
    try {
        std::vector<size_t> idx;
        if (record_indices && num_indices > 0) {
            idx.reserve(num_indices);
            for (size_t i = 0; i < num_indices; i++) {
                idx.push_back(static_cast<size_t>(record_indices[i]));
            }
        }
        s->inner.gen_data(idx);
    } catch (...) {
        // swallow — gen_data is fire-and-forget; caller can still inspect state
    }
}

extern "C" int onion_server_push_plaintexts(OnionServerHandle h,
                                            const uint64_t *plaintexts,
                                            uint64_t count,
                                            uint64_t offset,
                                            const uint64_t *record_indices,
                                            size_t num_record_indices) {
    auto *s = static_cast<OnionPirServer_t *>(h);
    if (!s || (!plaintexts && count > 0)) return 0;
    try {
        std::vector<size_t> rec;
        if (record_indices && num_record_indices > 0) {
            rec.reserve(num_record_indices);
            for (size_t i = 0; i < num_record_indices; i++) {
                rec.push_back(static_cast<size_t>(record_indices[i]));
            }
        }
        s->inner.push_plaintexts(plaintexts, static_cast<size_t>(count),
                                 static_cast<size_t>(offset), rec);
        return 1;
    } catch (...) {
        return 0;
    }
}

extern "C" OnionBuf onion_server_get_original_plaintext(OnionServerHandle h,
                                                       uint64_t pt_idx) {
    auto *s = static_cast<OnionPirServer_t *>(h);
    if (!s) return OnionBuf{nullptr, 0};
    try {
        RlwePt pt = s->inner.direct_get_original_plaintext(static_cast<size_t>(pt_idx));
        std::vector<uint8_t> bytes;
        serialize_plaintext(pt, bytes);
        return vec_to_buf(bytes);
    } catch (...) {
        return OnionBuf{nullptr, 0};
    }
}

extern "C" int onion_server_set_galois_keys(OnionServerHandle h, uint64_t client_id,
                                             const uint8_t *data, size_t len) {
    auto *s = static_cast<OnionPirServer_t *>(h);
    if (!s || !data) return 0;
    try {
        bvks::BvGaloisKeys keys = wire::deserialize_galois_keys(s->params, data, len);
        s->inner.set_client_bv_galois_key(static_cast<size_t>(client_id),
                                          std::move(keys));
        return 1;
    } catch (...) {
        return 0;
    }
}

extern "C" int onion_server_set_gsw_key(OnionServerHandle h, uint64_t client_id,
                                         const uint8_t *data, size_t len) {
    auto *s = static_cast<OnionPirServer_t *>(h);
    if (!s || !data) return 0;
    try {
        GSWCt gsw = wire::deserialize_gsw_key(s->params, data, len);
        s->inner.set_client_gsw_key(static_cast<size_t>(client_id), std::move(gsw));
        return 1;
    } catch (...) {
        return 0;
    }
}

extern "C" int onion_server_save_db(OnionServerHandle h, const char *path) {
    auto *s = static_cast<OnionPirServer_t *>(h);
    if (!s || !path) return 0;
    try {
        s->inner.save_db_to_file(std::string(path));
        return 1;
    } catch (...) {
        return 0;
    }
}

extern "C" int onion_server_load_db(OnionServerHandle h, const char *path) {
    auto *s = static_cast<OnionPirServer_t *>(h);
    if (!s || !path) return 0;
    try {
        return s->inner.load_db_from_file(std::string(path)) ? 1 : 0;
    } catch (...) {
        return 0;
    }
}

extern "C" int onion_server_load_db_from_borrowed(OnionServerHandle h,
                                                   const uint8_t *data,
                                                   size_t len) {
    auto *s = static_cast<OnionPirServer_t *>(h);
    if (!s || !data) return 0;
    try {
        return s->inner.load_db_from_borrowed(data, len) ? 1 : 0;
    } catch (...) {
        return 0;
    }
}

extern "C" uint64_t onion_server_db_blob_len(OnionServerHandle h) {
    auto *s = static_cast<OnionPirServer_t *>(h);
    return s ? static_cast<uint64_t>(s->inner.db_blob_size()) : 0;
}

extern "C" int onion_server_save_db_to_buffer(OnionServerHandle h, uint8_t *dst,
                                               size_t len) {
    auto *s = static_cast<OnionPirServer_t *>(h);
    if (!s || !dst) return 0;
    try {
        s->inner.save_db_to_buffer(dst, len);
        return 1;
    } catch (...) {
        return 0;
    }
}

// ─── SharedKeyStore ────────────────────────────────────────────────────────

extern "C" OnionKeyStoreHandle onion_key_store_new(void) {
    try {
        return new SharedKeyStore();
    } catch (...) {
        return nullptr;
    }
}

extern "C" void onion_key_store_free(OnionKeyStoreHandle h) {
    delete static_cast<SharedKeyStore *>(h);
}

extern "C" int onion_key_store_set_galois_keys(OnionKeyStoreHandle h,
                                               uint64_t client_id,
                                               const uint8_t *data, size_t len) {
    auto *store = static_cast<SharedKeyStore *>(h);
    if (!store || !data) return 0;
    try {
        bvks::BvGaloisKeys keys =
            wire::deserialize_galois_keys(shapeless_params(), data, len);
        store->set_galois_keys(static_cast<size_t>(client_id), std::move(keys));
        return 1;
    } catch (...) {
        return 0;
    }
}

extern "C" int onion_key_store_set_gsw_key(OnionKeyStoreHandle h,
                                           uint64_t client_id,
                                           const uint8_t *data, size_t len) {
    auto *store = static_cast<SharedKeyStore *>(h);
    if (!store || !data) return 0;
    try {
        GSWCt gsw = wire::deserialize_gsw_key(shapeless_params(), data, len);
        store->set_gsw_key(static_cast<size_t>(client_id), std::move(gsw));
        return 1;
    } catch (...) {
        return 0;
    }
}

extern "C" int onion_key_store_has_client(OnionKeyStoreHandle h, uint64_t client_id) {
    auto *store = static_cast<SharedKeyStore *>(h);
    if (!store) return 0;
    return store->has_client(static_cast<size_t>(client_id)) ? 1 : 0;
}

extern "C" void onion_key_store_remove(OnionKeyStoreHandle h, uint64_t client_id) {
    auto *store = static_cast<SharedKeyStore *>(h);
    if (!store) return;
    store->remove(static_cast<size_t>(client_id));
}

extern "C" uint64_t onion_key_store_size(OnionKeyStoreHandle h) {
    auto *store = static_cast<SharedKeyStore *>(h);
    if (!store) return 0;
    return static_cast<uint64_t>(store->size());
}

extern "C" void onion_server_set_key_store(OnionServerHandle server_h,
                                           OnionKeyStoreHandle store_h) {
    auto *s = static_cast<OnionPirServer_t *>(server_h);
    if (!s) return;
    s->inner.set_shared_key_store(static_cast<SharedKeyStore *>(store_h));
}

// ─── End SharedKeyStore ────────────────────────────────────────────────────

// ─── Indirect DB mode ──────────────────────────────────────────────────────

extern "C" OnionPreparedHandle onion_server_prepare_query(OnionServerHandle h,
                                                          uint64_t client_id,
                                                          const uint8_t *query,
                                                          size_t query_len) {
    auto *s = static_cast<OnionPirServer_t *>(h);
    if (!s || !query) return nullptr;
    try {
        RlweCt q = wire::deserialize_query(s->params, query, query_len);
        auto pq = std::make_unique<PirServer::PreparedQuery>();
        s->inner.prepare_query(static_cast<size_t>(client_id), q, *pq);
        return pq.release();
    } catch (...) {
        return nullptr;
    }
}

extern "C" void onion_prepared_free(OnionPreparedHandle p) {
    delete static_cast<PirServer::PreparedQuery *>(p);
}

extern "C" int onion_server_shared_first_dim_levels(const OnionServerHandle *servers,
                                                    const OnionPreparedHandle *prepared,
                                                    size_t count, size_t level_begin,
                                                    size_t level_end) {
    try {
        std::vector<PirServer *> ss(count);
        std::vector<const PirServer::PreparedQuery *> qs(count);
        for (size_t i = 0; i < count; ++i) {
            auto *s = static_cast<OnionPirServer_t *>(servers[i]);
            if (!s || !prepared[i]) return 0;
            ss[i] = &s->inner;
            qs[i] = static_cast<const PirServer::PreparedQuery *>(prepared[i]);
        }
        PirServer::shared_first_dim_levels(ss.data(), qs.data(), count,
                                           level_begin, level_end);
        return 1;
    } catch (...) {
        return 0;
    }
}

extern "C" OnionBuf onion_server_finish_query(OnionServerHandle h, OnionPreparedHandle p) {
    auto *s = static_cast<OnionPirServer_t *>(h);
    auto *pq = static_cast<PirServer::PreparedQuery *>(p);
    if (!s || !pq) return OnionBuf{nullptr, 0};
    try {
        RlweCt response = s->inner.finish_query(*pq);
        std::stringstream ss;
        s->inner.save_resp_to_stream(response, ss);
        const std::string str = ss.str();
        std::vector<uint8_t> bytes(str.begin(), str.end());
        return vec_to_buf(bytes);
    } catch (...) {
        return OnionBuf{nullptr, 0};
    }
}

extern "C" int onion_server_set_shared_database(OnionServerHandle h,
                                                const uint64_t *store,
                                                uint64_t shared_num_entries,
                                                const uint32_t *index_table,
                                                uint64_t index_table_len) {
    auto *s = static_cast<OnionPirServer_t *>(h);
    if (!s) return 0;
    try {
        // db_coeff_t is uint64 in the default (n=2048,K=1) config. If a future
        // build switches to uint32, the FFI signature stays uint64 and the
        // cast below clamps each entry — caller-facing format is always u64
        // for simplicity. Today this is a no-op cast.
        s->inner.set_shared_database(
            reinterpret_cast<const db_coeff_t *>(store),
            static_cast<size_t>(shared_num_entries),
            index_table,
            static_cast<size_t>(index_table_len));
        return 1;
    } catch (...) {
        return 0;
    }
}

extern "C" int onion_ntt_into_shared_store(uint64_t *store,
                                           uint64_t shared_num_entries,
                                           const uint64_t *plaintexts,
                                           uint64_t count, uint64_t offset) {
    if (!store || (!plaintexts && count > 0)) return 0;
    if (sizeof(db_coeff_t) != sizeof(uint64_t)) return 0;
    try {
        PirServer::ntt_into_shared_store(
            shapeless_params(), plaintexts, static_cast<size_t>(count),
            static_cast<size_t>(offset), reinterpret_cast<db_coeff_t *>(store),
            static_cast<size_t>(shared_num_entries));
        return 1;
    } catch (...) {
        return 0;
    }
}

// ─── End indirect DB mode ──────────────────────────────────────────────────

// ─── QueryQueue (non-WASM only — uses std::thread) ─────────────────────────

#ifndef __EMSCRIPTEN__

extern "C" OnionQueueHandle onion_queue_new(OnionServerHandle server_h) {
    auto *s = static_cast<OnionPirServer_t *>(server_h);
    if (!s) return nullptr;
    try {
        return new QueryQueue(s->inner);
    } catch (...) {
        return nullptr;
    }
}

extern "C" void onion_queue_free(OnionQueueHandle h) {
    delete static_cast<QueryQueue *>(h);
}

extern "C" void onion_queue_stop(OnionQueueHandle h) {
    auto *q = static_cast<QueryQueue *>(h);
    if (q) q->stop();
}

extern "C" uint64_t onion_queue_submit(OnionQueueHandle h, uint64_t client_id,
                                       const uint8_t *query, size_t query_len) {
    auto *q = static_cast<QueryQueue *>(h);
    if (!q || !query) return 0;
    try {
        return q->submit(static_cast<size_t>(client_id), query, query_len);
    } catch (...) {
        return 0;
    }
}

extern "C" int onion_queue_status(OnionQueueHandle h, uint64_t ticket) {
    auto *q = static_cast<QueryQueue *>(h);
    if (!q) return ONION_QUERY_NOT_FOUND;
    return static_cast<int>(q->status(ticket));
}

extern "C" OnionBuf onion_queue_result(OnionQueueHandle h, uint64_t ticket) {
    auto *q = static_cast<QueryQueue *>(h);
    if (!q) return OnionBuf{nullptr, 0};
    std::vector<uint8_t> bytes;
    if (!q->result(ticket, bytes)) return OnionBuf{nullptr, 0};
    return vec_to_buf(bytes);
}

#endif  // __EMSCRIPTEN__

// ─── End QueryQueue ────────────────────────────────────────────────────────

extern "C" OnionBuf onion_server_answer_query(OnionServerHandle h, uint64_t client_id,
                                              const uint8_t *query, size_t query_len) {
    auto *s = static_cast<OnionPirServer_t *>(h);
    if (!s || !query) return OnionBuf{nullptr, 0};
    try {
        RlweCt q = wire::deserialize_query(s->params, query, query_len);
        RlweCt response = s->inner.make_query(static_cast<size_t>(client_id), q);
        std::stringstream ss;
        s->inner.save_resp_to_stream(response, ss);
        const std::string str = ss.str();
        std::vector<uint8_t> bytes(str.begin(), str.end());
        return vec_to_buf(bytes);
    } catch (...) {
        return OnionBuf{nullptr, 0};
    }
}
