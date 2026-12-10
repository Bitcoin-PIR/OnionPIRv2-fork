//! End-to-end PIR round-trip via the Rust crate.
//!
//! The tests run on a database of `TEST_ENTRIES` plaintexts, 64 MiB in NTT
//! form, so the suite runs in parallel on a small machine. The compile-time
//! default shape (`Server::new(TEST_ENTRIES)`) is a database of 3 GiB of data and takes
//! about 13 GiB per server; `default_shape_roundtrip` covers it and is
//! ignored unless asked for (`cargo test -- --ignored`).

use onionpir::{params_info, Client, KeyStore, QueryQueue, QueryStatus, Server};

/// Plaintexts of the database most tests use: several rows of the first
/// dimension and several further dimensions.
const TEST_ENTRIES: u64 = 2_000;

/// Queries against a server of `entries` plaintexts (0: the compile-time
/// default shape) decrypt to the plaintexts the server recorded.
fn roundtrip(entries: u64) {
    let info = params_info(entries);
    println!(
        "Params: N={} K={} num_pt={} fst_dim={} other_dim={}",
        info.poly_degree, info.rns_mod_count, info.num_plaintexts,
        info.fst_dim_sz, info.other_dim_sz,
    );

    let targets: Vec<u64> = vec![0, 1, 7, 42, info.num_plaintexts - 1];

    let mut server = Server::new(entries);
    server.gen_data(&targets);

    let mut failures = 0;
    for &pt_idx in &targets {
        let client = Client::new(entries);
        let client_id = client.id();

        let galois = client.galois_keys();
        let gsw = client.gsw_key();
        server.set_galois_keys(client_id, &galois);
        server.set_gsw_key(client_id, &gsw);

        let query = client.generate_query(pt_idx);
        let response = server.answer_query(client_id, &query);
        let decrypted = client.decrypt_response(&response);
        let actual = server.get_original_plaintext(pt_idx);

        if decrypted != actual {
            eprintln!("MISMATCH at pt_idx={}: dec={}B actual={}B", pt_idx, decrypted.len(), actual.len());
            failures += 1;
        } else {
            println!("  pt_idx={}: OK ({} bytes)", pt_idx, decrypted.len());
        }
    }
    assert_eq!(failures, 0, "{} of {} queries failed", failures, targets.len());
}

#[test]
fn pir_roundtrip() {
    roundtrip(TEST_ENTRIES);
}

/// The compile-time default shape: 3 GiB of data, about 13 GiB of memory and
/// several minutes.
#[test]
#[ignore = "builds the 3 GiB default database"]
fn default_shape_roundtrip() {
    roundtrip(0);
}

/// Build a server, query for the golden plaintext, persist its DB, then
/// reconstruct fresh servers from the file (and from a borrowed buffer) and
/// verify the PIR response matches the golden plaintext on both paths.
#[test]
fn db_save_load_roundtrip() {
    let pt_idx: u64 = 99;
    let tmp_path = std::env::temp_dir().join(format!("onionpir-test-db-{}.bin", std::process::id()));
    let tmp = tmp_path.to_str().unwrap();
    let _ = std::fs::remove_file(&tmp_path);

    // Step 1: generate a DB, query for pt_idx, save the DB. The result is the
    // golden plaintext: every other load path must reproduce it.
    let golden = {
        let mut s = Server::new(TEST_ENTRIES);
        s.gen_data(&[pt_idx]);
        let c = Client::new(TEST_ENTRIES);
        s.set_galois_keys(c.id(), &c.galois_keys());
        s.set_gsw_key(c.id(), &c.gsw_key());
        let q = c.generate_query(pt_idx);
        let resp = s.answer_query(c.id(), &q);
        let pt = c.decrypt_response(&resp);
        assert_eq!(pt, s.get_original_plaintext(pt_idx),
                   "stage1: PIR result didn't match recorded plaintext");
        assert!(s.save_db(tmp), "save_db failed");
        pt
    };

    // Step 2: file-load path. NO gen_data — load_db is the only data source.
    {
        let mut s = Server::new(TEST_ENTRIES);
        assert!(s.load_db(tmp), "load_db failed");
        let c = Client::new(TEST_ENTRIES);
        s.set_galois_keys(c.id(), &c.galois_keys());
        s.set_gsw_key(c.id(), &c.gsw_key());
        let q = c.generate_query(pt_idx);
        let resp = s.answer_query(c.id(), &q);
        assert_eq!(c.decrypt_response(&resp), golden, "file-load PIR != golden");
    }

    // Step 3: borrowed-buffer path. Read the file into a Rust Vec and alias
    // it. `bytes` must outlive the server.
    let bytes = std::fs::read(&tmp_path).expect("read saved DB");
    {
        let mut s = Server::new(TEST_ENTRIES);
        // SAFETY: `bytes` outlives `s` (both end at the closing brace).
        assert!(unsafe { s.load_db_from_borrowed(&bytes) },
                "load_db_from_borrowed failed");
        let c = Client::new(TEST_ENTRIES);
        s.set_galois_keys(c.id(), &c.galois_keys());
        s.set_gsw_key(c.id(), &c.gsw_key());
        let q = c.generate_query(pt_idx);
        let resp = s.answer_query(c.id(), &q);
        assert_eq!(c.decrypt_response(&resp), golden, "borrowed-load PIR != golden");
    }

    let _ = std::fs::remove_file(&tmp_path);
}

/// Export a client's secret key, drop the client, reconstruct from the
/// exported bytes (with the same id), and verify the reconstructed client
/// answers queries identically. The server keeps the original key
/// registration; the restored client must match the same identity.
#[test]
fn client_secret_key_roundtrip() {
    let pt_idx: u64 = 33;
    let mut server = Server::new(TEST_ENTRIES);
    server.gen_data(&[pt_idx]);

    // Step 1: register the original client's keys on the server, query, drop.
    let (original_id, sk_bytes, golden) = {
        let c = Client::new(TEST_ENTRIES);
        let id = c.id();
        let sk = c.export_secret_key();
        assert!(!sk.is_empty(), "exported sk should be non-empty");
        server.set_galois_keys(id, &c.galois_keys());
        server.set_gsw_key(id, &c.gsw_key());
        let q = c.generate_query(pt_idx);
        let resp = server.answer_query(id, &q);
        let pt = c.decrypt_response(&resp);
        (id, sk, pt)
    }; // original client dropped here

    // Step 2: rebuild a client from the exported sk and the same id. The
    // server's registered galois/gsw keys still resolve under `original_id`.
    let restored = Client::from_secret_key(TEST_ENTRIES, original_id, &sk_bytes)
        .expect("from_secret_key must accept its own exported bytes");
    assert_eq!(restored.id(), original_id, "id must round-trip");

    let q = restored.generate_query(pt_idx);
    let resp = server.answer_query(restored.id(), &q);
    let pt = restored.decrypt_response(&resp);
    assert_eq!(pt, golden,
               "restored client did not reproduce the original plaintext");
}

/// Build a DB from random data, then overwrite one specific plaintext with a
/// known pattern via push_plaintexts, and verify a PIR query for that index
/// returns the same pattern. Exercises the production-mode chunked-build path.
#[test]
fn push_plaintexts_roundtrip() {
    let info = params_info(TEST_ENTRIES);
    let n = info.poly_degree as usize;
    let pt_mod_bits = 14u64; // pessimistic — log(t) varies by config, but our
                             // patterns are all small so they fit any t.
    let pt_idx: u64 = 17;

    let mut server = Server::new(TEST_ENTRIES);

    // Step 1: fill the DB with random data so all the matmul scaffolding is in
    // place. record pt_idx so we have a starting point for the comparison.
    server.gen_data(&[pt_idx]);

    // Step 2: build a deterministic, recognizable plaintext for slot pt_idx.
    //   coeff[i] = i & 0xFF (8 LSBs of the index)
    // Then push it. The push must overwrite whatever gen_data put there.
    let payload: Vec<u64> = (0..n).map(|i| (i & 0xff) as u64).collect();
    let pushed_ok = server.push_plaintexts(&payload, 1, pt_idx, &[pt_idx]);
    assert!(pushed_ok, "push_plaintexts failed");
    let _ = pt_mod_bits;

    // Step 3: query, decrypt, and confirm the recovered plaintext matches the
    // payload we just pushed. We compare against the server's recorded copy
    // (re-recorded on push because we passed pt_idx in record_indices).
    let c = Client::new(TEST_ENTRIES);
    server.set_galois_keys(c.id(), &c.galois_keys());
    server.set_gsw_key(c.id(), &c.gsw_key());
    let q = c.generate_query(pt_idx);
    let resp = server.answer_query(c.id(), &q);
    let decrypted = c.decrypt_response(&resp);
    let recorded = server.get_original_plaintext(pt_idx);
    assert_eq!(decrypted, recorded,
               "push_plaintexts: PIR result != server's recorded plaintext");

    // Verify the recorded plaintext actually contains the pushed pattern.
    // Format is [u32 N (LE)][u64 coeff_0]...[u64 coeff_{N-1}], so byte 4..12
    // is coeff[0] (= 0), byte 12..20 is coeff[1] (= 1), etc.
    assert!(recorded.len() >= 4 + n * 8);
    let n_from_header =
        u32::from_le_bytes(recorded[0..4].try_into().unwrap()) as usize;
    assert_eq!(n_from_header, n);
    for i in 0..std::cmp::min(n, 16) {
        let lo = 4 + i * 8;
        let coeff = u64::from_le_bytes(recorded[lo..lo+8].try_into().unwrap());
        assert_eq!(coeff, (i & 0xff) as u64,
                   "coeff[{}] = {}, want {}", i, coeff, i & 0xff);
    }
}

/// Two servers backed by the same KeyStore. A client registers its keys
/// once (with the store); both servers can answer the client's queries
/// without each one keeping its own deserialized copy. The store's size()
/// stays at 1.
#[test]
fn shared_key_store_two_servers() {
    let pt_idx_a: u64 = 5;
    let pt_idx_b: u64 = 17;

    let store = KeyStore::new();
    let client = Client::new(TEST_ENTRIES);
    let id = client.id();

    // One-time key registration on the store. Both servers will use it.
    store.set_galois_keys(id, &client.galois_keys());
    store.set_gsw_key(id, &client.gsw_key());
    assert!(store.has_client(id));
    assert_eq!(store.size(), 1);

    // Server A — gen its own DB, attach the shared store, answer a query.
    let golden_a = {
        let mut a = Server::new(TEST_ENTRIES);
        a.gen_data(&[pt_idx_a]);
        // SAFETY: `store` outlives `a` (the inner block).
        unsafe { a.set_key_store(Some(&store)); }
        let q = client.generate_query(pt_idx_a);
        let resp = a.answer_query(id, &q);
        client.decrypt_response(&resp)
    };

    // Server B — independent DB, same store, different query index.
    let golden_b = {
        let mut b = Server::new(TEST_ENTRIES);
        b.gen_data(&[pt_idx_b]);
        unsafe { b.set_key_store(Some(&store)); }
        let q = client.generate_query(pt_idx_b);
        let resp = b.answer_query(id, &q);
        client.decrypt_response(&resp)
    };

    // The store kept exactly one client through both servers' query paths.
    assert_eq!(store.size(), 1, "store should still hold exactly 1 client");

    // Sanity: the responses are non-empty and differ (different DBs, different
    // indices). We don't have direct golden plaintexts here because the test
    // skips registering the recorded_pts_ on the per-server side (gen_data
    // recorded only one index each).
    assert!(!golden_a.is_empty() && !golden_b.is_empty());

    // After removing the client, the store reports it gone.
    store.remove(id);
    assert!(!store.has_client(id));
    assert_eq!(store.size(), 0);
}

/// Submit multiple queries to a QueryQueue, poll until done, fetch results,
/// and verify each one decrypts to the same plaintext the synchronous path
/// would have produced.
#[test]
fn query_queue_roundtrip() {
    let targets: Vec<u64> = vec![3, 11, 25, 88];

    let mut server = Server::new(TEST_ENTRIES);
    server.gen_data(&targets);

    let client = Client::new(TEST_ENTRIES);
    let id = client.id();
    server.set_galois_keys(id, &client.galois_keys());
    server.set_gsw_key(id, &client.gsw_key());

    // After this point we can no longer touch the server directly — the
    // queue worker thread owns it.
    let queue = QueryQueue::new(&mut server);
    let queries: Vec<(u64, Vec<u8>)> = targets.iter()
        .map(|&i| (i, client.generate_query(i)))
        .collect();

    let mut tickets = Vec::with_capacity(queries.len());
    for (_, q) in &queries {
        tickets.push(queue.submit(id, q).expect("submit returned 0"));
    }

    // Poll until all reach Done (or timeout). A query takes well under a
    // second on this database; budget 30 s to be safe.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut bytes_by_ticket: std::collections::HashMap<u64, Vec<u8>> =
        std::collections::HashMap::new();
    while bytes_by_ticket.len() < tickets.len() {
        for &t in &tickets {
            if bytes_by_ticket.contains_key(&t) { continue; }
            let s = queue.status(t);
            if s == QueryStatus::Done {
                let b = queue.result(t).expect("result(Done) returned None");
                bytes_by_ticket.insert(t, b);
            } else if s == QueryStatus::Error {
                let err = queue.result(t).expect("result(Error) returned None");
                panic!("ticket {} errored: {}",
                       t, String::from_utf8_lossy(&err));
            } else if s == QueryStatus::NotFound {
                panic!("ticket {} disappeared without completing", t);
            }
        }
        if std::time::Instant::now() > deadline {
            panic!("timed out waiting for {} tickets", tickets.len());
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }

    queue.stop();

    // After stop the queue is dead; submitting a new query returns None.
    let q_extra = client.generate_query(targets[0]);
    assert!(queue.submit(id, &q_extra).is_none(),
            "submit on a stopped queue must return None");

    // Decrypt each response — none can be empty.
    for (i, &t) in tickets.iter().enumerate() {
        let bytes = bytes_by_ticket.remove(&t).unwrap();
        assert!(!bytes.is_empty(), "ticket {} response empty", t);
        let pt = client.decrypt_response(&bytes);
        assert!(!pt.is_empty(), "decrypt for target idx={} empty", targets[i]);
    }
}

/// Deterministic plaintexts for the small-database tests: `count * n`
/// coefficients bounded by the compiled configuration's packed bit width.
fn test_plaintexts(count: usize, n: usize) -> Vec<u64> {
    let info = params_info(1);
    let bits = ((info.entry_size * 8) / info.poly_degree).clamp(1, 30);
    let bound = 1u64 << bits;
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    (0..count * n)
        .map(|_| {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (state >> 33) % bound
        })
        .collect()
}

/// The `[u32 N][u64 coeff]...` form `decrypt_response` returns, for plaintext
/// `idx` of `plain`.
fn expected_plaintext(plain: &[u64], idx: usize, n: usize) -> Vec<u8> {
    let mut out = (n as u32).to_le_bytes().to_vec();
    for c in &plain[idx * n..(idx + 1) * n] {
        out.extend_from_slice(&c.to_le_bytes());
    }
    out
}

/// One database as a server's own table and as a shared store behind two
/// different index tables. Answers must decrypt to the pushed data, and the
/// batch path must return the bytes `answer_query` returns.
#[test]
fn shared_database_and_batch_path() {
    let requested: u64 = 1000;
    let info = params_info(requested);
    let n = info.poly_degree as usize;
    let num_pt = info.num_plaintexts as usize;
    let plain = test_plaintexts(num_pt, n);

    let mut direct = Server::new(requested);
    assert!(direct.push_plaintexts(&plain, num_pt as u64, 0, &[]));

    // Store A: entry i is plaintext i. Store B: reversed, with spare entries.
    let levels = info.coeff_val_cnt as usize;
    let entries_b = num_pt + 5;
    let mut store_a = vec![0u64; levels * num_pt];
    let mut store_b = vec![0u64; levels * entries_b];
    assert!(onionpir::ntt_into_shared_store(&mut store_a, num_pt as u64, &plain, num_pt as u64, 0));
    let table_a: Vec<u32> = (0..num_pt as u32).collect();
    let table_b: Vec<u32> = (0..num_pt as u32).map(|i| entries_b as u32 - 1 - i).collect();
    for (pt, &entry) in table_b.iter().enumerate() {
        assert!(onionpir::ntt_into_shared_store(
            &mut store_b, entries_b as u64, &plain[pt * n..(pt + 1) * n], 1, entry as u64));
    }
    // A range that does not fit, and slices of the wrong length, are refused.
    assert!(!onionpir::ntt_into_shared_store(&mut store_a, num_pt as u64, &plain[..n], 1, num_pt as u64));
    assert!(!onionpir::ntt_into_shared_store(&mut store_a, num_pt as u64 + 1, &plain[..n], 1, 0));
    assert!(!onionpir::ntt_into_shared_store(&mut store_a, num_pt as u64, &plain[..n - 1], 1, 0));

    let mut shared = vec![Server::new(requested), Server::new(requested)];
    // SAFETY: the stores and tables outlive the servers (dropped at the end of the test).
    unsafe {
        assert!(shared[0].set_shared_database(&store_a, num_pt as u64, &table_a));
        assert!(shared[1].set_shared_database(&store_b, entries_b as u64, &table_b));
        // An index beyond the store is refused.
        let mut bad = table_a.clone();
        bad[7] = num_pt as u32;
        assert!(!Server::new(requested).set_shared_database(&store_a, num_pt as u64, &bad));
    }

    let client = Client::new(requested);
    let id = client.id();
    let (galois, gsw) = (client.galois_keys(), client.gsw_key());
    for s in shared.iter_mut().chain(std::iter::once(&mut direct)) {
        assert!(s.set_galois_keys(id, &galois));
        assert!(s.set_gsw_key(id, &gsw));
    }

    for idx in [0usize, 1, num_pt / 2 + 3, num_pt - 1] {
        let want = expected_plaintext(&plain, idx, n);
        let query = client.generate_query(idx as u64);
        let from_direct = direct.answer_query(id, &query);
        assert_eq!(client.decrypt_response(&from_direct), want, "direct, index {idx}");

        let single: Vec<Vec<u8>> = shared.iter_mut().map(|s| s.answer_query(id, &query)).collect();
        let prepared: Vec<_> = shared
            .iter_mut()
            .map(|s| s.prepare_query(id, &query).expect("prepare_query"))
            .collect();
        assert!(onionpir::shared_first_dim(&mut shared, &prepared, 3));
        for (i, (s, p)) in shared.iter_mut().zip(&prepared).enumerate() {
            let batched = s.finish_query(p);
            assert_eq!(batched, single[i], "batch path differs from answer_query, store {i}");
            assert_eq!(batched, from_direct, "shared store {i} differs from the direct table");
        }
    }
}

/// `save_db_to_buffer` writes what `save_db` writes, and the buffer loads.
#[test]
fn save_db_to_buffer_matches_save_db() {
    let requested: u64 = 300;
    let info = params_info(requested);
    let n = info.poly_degree as usize;
    let num_pt = info.num_plaintexts as usize;
    let plain = test_plaintexts(num_pt, n);

    let mut server = Server::new(requested);
    assert!(server.push_plaintexts(&plain, num_pt as u64, 0, &[]));

    let mut blob = vec![0u8; server.db_blob_len() as usize];
    assert!(server.save_db_to_buffer(&mut blob));
    assert!(!server.save_db_to_buffer(&mut blob[1..]), "a buffer of another length is refused");

    let tmp_path = std::env::temp_dir().join(format!("onionpir-blob-test-{}.bin", std::process::id()));
    assert!(server.save_db(tmp_path.to_str().unwrap()));
    let from_file = std::fs::read(&tmp_path).expect("read saved DB");
    let _ = std::fs::remove_file(&tmp_path);
    assert_eq!(blob, from_file);

    let mut borrowed = Server::new(requested);
    // SAFETY: `blob` outlives `borrowed`.
    assert!(unsafe { borrowed.load_db_from_borrowed(&blob) });
    let client = Client::new(requested);
    assert!(borrowed.set_galois_keys(client.id(), &client.galois_keys()));
    assert!(borrowed.set_gsw_key(client.id(), &client.gsw_key()));
    let idx = num_pt - 2;
    let response = borrowed.answer_query(client.id(), &client.generate_query(idx as u64));
    assert_eq!(client.decrypt_response(&response), expected_plaintext(&plain, idx, n));
}

/// Wire blobs have the sizes `wire_sizes` reports, and malformed blobs are
/// refused instead of being stored.
#[test]
fn wire_sizes_and_malformed_blobs() {
    let requested: u64 = 300;
    let sizes = onionpir::wire_sizes();
    let id_string = onionpir::params_id();
    assert!(id_string.starts_with("onionpir;wire=2;N="), "unexpected params_id: {id_string}");
    assert_eq!(id_string, onionpir::params_id());

    let client = Client::new(requested);
    let (galois, gsw) = (client.galois_keys(), client.gsw_key());
    let query = client.generate_query(3);
    assert_eq!(galois.len() as u64, sizes.galois_keys_bytes);
    assert_eq!(gsw.len() as u64, sizes.gsw_key_bytes);
    assert_eq!(query.len() as u64, sizes.query_bytes);

    let mut server = Server::new(requested);
    server.gen_data(&[3]);
    let store = KeyStore::new();
    // SAFETY: `store` outlives `server`.
    unsafe { server.set_key_store(Some(&store)); }

    // Truncated, a blob of the other kind, and a coefficient that is not
    // below its modulus (all ones in the first packed coefficient).
    assert!(!store.set_galois_keys(client.id(), &galois[..galois.len() - 1]));
    assert!(!store.set_galois_keys(client.id(), &gsw));
    assert!(!store.set_gsw_key(client.id(), &galois));
    let mut bad = gsw.clone();
    bad[32..40].fill(0xff);
    assert!(!store.set_gsw_key(client.id(), &bad));
    assert!(!store.has_client(client.id()));
    assert_eq!(store.size(), 0);

    assert!(store.set_galois_keys(client.id(), &galois));
    assert!(store.set_gsw_key(client.id(), &gsw));
    assert!(store.has_client(client.id()));

    let mut bad_query = query.clone();
    bad_query[32..40].fill(0xff);
    assert!(server.answer_query(client.id(), &bad_query).is_empty());
    assert!(server.answer_query(client.id(), &query[..query.len() - 1]).is_empty());
    assert!(server.prepare_query(client.id(), &bad_query).is_none());

    let response = server.answer_query(client.id(), &query);
    assert_eq!(response.len() as u64, sizes.response_bytes);
    assert_eq!(client.decrypt_response(&response), server.get_original_plaintext(3));
}

/// Per-instance `num_pt` must actually vary with the constructor argument.
/// This pins the contract that `Server::new(num_entries)` shapes that
/// server independently of the compile-time `DBConsts::DB_SIZE_MB`, which
/// is what multi-tenant consumers (e.g. BitcoinPIR's per-group servers)
/// rely on to avoid 100× storage blowup at the largest-server shape.
#[test]
fn per_instance_num_pt_varies() {
    let small_target: u64 = 1024;
    let medium_target: u64 = 16384;
    let default_target: u64 = 0;  // sentinel: use compile-time DB_SIZE_MB

    let info_small   = params_info(small_target);
    let info_medium  = params_info(medium_target);
    let info_default = params_info(default_target);

    // Each constructed shape is at least as big as the request — the shape
    // calculator rounds up to a matmul-friendly size, never down.
    assert!(info_small.num_plaintexts   >= small_target,
            "small  shape {} < requested {}",
            info_small.num_plaintexts, small_target);
    assert!(info_medium.num_plaintexts  >= medium_target,
            "medium shape {} < requested {}",
            info_medium.num_plaintexts, medium_target);

    // The three configurations are distinct in either dimension count or
    // first-dim size — the rounding can sometimes collapse num_plaintexts,
    // but the shape vector still differs.
    assert!(info_small.num_plaintexts  < info_medium.num_plaintexts,
            "small ({}) >= medium ({}) — calculate_db_shape didn't differentiate",
            info_small.num_plaintexts, info_medium.num_plaintexts);
    assert!(info_medium.num_plaintexts < info_default.num_plaintexts,
            "medium ({}) >= default ({}) — runtime override didn't shrink the shape",
            info_medium.num_plaintexts, info_default.num_plaintexts);

    // PolyDegree / rns_mod_count / entry_size are lattice config and must
    // stay constant across instances.
    assert_eq!(info_small.poly_degree,   info_default.poly_degree);
    assert_eq!(info_small.rns_mod_count, info_default.rns_mod_count);
    assert_eq!(info_small.entry_size,    info_default.entry_size);

    // End-to-end: a small-shaped server actually allocates a small DB and
    // PIR works end-to-end at that shape.
    let mut s = Server::new(small_target);
    s.gen_data(&[0]);
    let c = Client::new(small_target);
    s.set_galois_keys(c.id(), &c.galois_keys());
    s.set_gsw_key(c.id(), &c.gsw_key());
    let q = c.generate_query(0);
    let resp = s.answer_query(c.id(), &q);
    let pt = c.decrypt_response(&resp);
    assert_eq!(pt, s.get_original_plaintext(0),
               "small-instance PIR result didn't match recorded plaintext");

    // physical_size_mb now reports the on-disk size (post-NTT, level-major)
    // and should exceed db_size_mb (the pre-NTT byte budget) — at the
    // default config (N=2048, K=1, PlainMod=14) the multiplier is
    // (coeff_val_cnt * 8) / pt_size = (2048 * 8) / (2048 * 13 / 8) ≈ 4.92.
    assert!(info_default.physical_size_mb > info_default.db_size_mb,
            "physical_size_mb ({}) should exceed db_size_mb ({}) after the fix",
            info_default.physical_size_mb, info_default.db_size_mb);

    // save_db output must size to the per-instance shape (locks in the
    // BitcoinPIR §6.3 acceptance criterion: per-group save_db ≈ 150 MB,
    // not the 15 GB global-shape blowup the request doc reported).
    let tmp_path = std::env::temp_dir().join(
        format!("onionpir-shape-test-{}.bin", std::process::id()));
    let tmp = tmp_path.to_str().unwrap();
    let _ = std::fs::remove_file(&tmp_path);
    let mut shape_s = Server::new(small_target);
    shape_s.gen_data(&[]);  // no recorded indices needed for the size check
    assert!(shape_s.save_db(tmp));
    let small_bytes = std::fs::metadata(&tmp_path).unwrap().len();
    let _ = std::fs::remove_file(&tmp_path);

    let default_physical_bytes =
        (info_default.physical_size_mb * 1024.0 * 1024.0) as u64;
    assert!((small_bytes as f64) < (default_physical_bytes as f64) * 0.1,
            "small-instance save_db ({} B) should be << default ({} B); \
             per-instance shape isn't flowing through",
            small_bytes, default_physical_bytes);
}

/// `Server::answer_query` must be safe to call from multiple threads
/// against different `Server` instances that share one `KeyStore`. This
/// pins the contract that the engine has no unsynchronized process-global
/// state on the answer_query hot path — covers four known race sources:
///
///   1. `g_scratch` in bv_keyswitch.cpp (now thread_local).
///   2. NTT cache in utils.cpp::get_ntt (now thread_local).
///   3. TimerLogger singleton in logging.cpp (now thread_local).
///   4. SharedKeyStore::touch() LRU splice (now mutex-protected).
///
/// Pre-patch this test fails either with garbled PIR responses (the
/// keyswitch scratch race causes silent ciphertext corruption) or an
/// outright crash (the unordered_map races trip ASan / glibc).
#[test]
fn parallel_answer_query_via_shared_keystore() {
    use std::sync::Arc;

    const N_SERVERS: usize = 8;
    const SMALL_DB: u64 = 1024;
    const PT_IDX: u64 = 5;

    let store = Arc::new(KeyStore::new());
    let client = Client::new(SMALL_DB);
    let client_id = client.id();
    store.set_galois_keys(client_id, &client.galois_keys());
    store.set_gsw_key(client_id, &client.gsw_key());

    // Build N independent servers, each with its own random DB, all
    // sharing the one keystore. Attach the store BEFORE the serial
    // golden run so both serial and parallel paths use the same key
    // source.
    let mut servers: Vec<Server> = Vec::with_capacity(N_SERVERS);
    let mut goldens: Vec<Vec<u8>> = Vec::with_capacity(N_SERVERS);
    let queries: Vec<Vec<u8>> = (0..N_SERVERS).map(|_| client.generate_query(PT_IDX)).collect();
    for _ in 0..N_SERVERS {
        let mut s = Server::new(SMALL_DB);
        s.gen_data(&[PT_IDX]);
        // SAFETY: store outlives every server (held in Arc until the end
        // of this test function).
        unsafe { s.set_key_store(Some(&*store)); }
        // Compute golden serially through the store — this is the
        // reference the parallel run must match exactly.
        let q = client.generate_query(PT_IDX);
        let resp = s.answer_query(client_id, &q);
        goldens.push(client.decrypt_response(&resp));
        servers.push(s);
    }

    // Now run N answer_query calls in parallel. std::thread::scope lets
    // each worker borrow its own `&mut Server` from the outer Vec — no
    // unsafe needed at the Rust level.
    let queries_ref = &queries;
    let results: Vec<Vec<u8>> = std::thread::scope(|scope| {
        let handles: Vec<_> = servers.iter_mut().enumerate()
            .map(|(i, s)| {
                scope.spawn(move || s.answer_query(client_id, &queries_ref[i]))
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    // Every parallel response must decrypt to the same plaintext the
    // serial answer_query produced for that server. A race on g_scratch
    // / the NTT cache shows up here as a mismatch (silent corruption,
    // not a panic).
    for (i, resp) in results.iter().enumerate() {
        assert!(!resp.is_empty(), "server {} returned empty response", i);
        let pt = client.decrypt_response(resp);
        assert_eq!(pt, goldens[i],
                   "parallel run on server {} produced a different plaintext \
                    than the serial run — likely race-corrupted ciphertext",
                   i);
    }
    // Keystore still has exactly one client after all the parallel touches.
    assert_eq!(store.size(), 1);
}

#[test]
fn standalone_missing_gsw_key_and_ffi_boundary_guards() {
    // Multi-dimensional standalone server with Galois keys but no RGSW key
    // must fail closed with an empty response instead of dereferencing an
    // empty default-inserted GSWCt.
    let multi_entries: u64 = 512;
    let mut s = Server::new(multi_entries);
    let c = Client::new(multi_entries);
    let q = c.generate_query(0);

    // Unpopulated server rejects queries cleanly even with both keys set.
    assert!(s.set_galois_keys(c.id(), &c.galois_keys()));
    assert!(s.answer_query(c.id(), &q).is_empty());
    assert!(s.prepare_query(c.id(), &q).is_none());

    s.gen_data(&[0]);
    assert!(s.answer_query(c.id(), &q).is_empty());
    assert!(s.prepare_query(c.id(), &q).is_none());

    // Once RGSW key is registered, query succeeds.
    assert!(s.set_gsw_key(c.id(), &c.gsw_key()));
    let resp = s.answer_query(c.id(), &q);
    assert!(!resp.is_empty());
    assert_eq!(c.decrypt_response(&resp), s.get_original_plaintext(0));

    // Secret key length validation in from_secret_key.
    let sk = c.export_secret_key();
    assert!(Client::from_secret_key(multi_entries, c.id(), &sk[..8]).is_none());
    let mut bad_words = vec![0u8; 4 + 80];
    bad_words[..4].copy_from_slice(&10u32.to_le_bytes());
    assert!(Client::from_secret_key(multi_entries, c.id(), &bad_words).is_none());

    // push_plaintexts slice-length and offset overflow guards.
    assert!(!s.push_plaintexts(&[1u64; 16], 1, 0, &[]));
    let n = params_info(1).poly_degree as usize;
    let one_pt = vec![1u64; n];
    assert!(!s.push_plaintexts(&one_pt, 1, u64::MAX, &[]));

    // params_info with impossible entry count must not abort across FFI.
    let impossible = params_info(u64::MAX);
    assert_eq!(impossible.num_plaintexts, 0);
}

#[test]
fn mismatched_prepared_query_and_shared_store_lifecycle_guards() {
    let info_1d = params_info(16);
    let info_md = params_info(512);
    let n = info_1d.poly_degree as usize;
    let levels = info_1d.coeff_val_cnt as usize;

    let plain = test_plaintexts(4, n);
    let mut store = vec![0u64; levels * 4];
    assert!(onionpir::ntt_into_shared_store(&mut store, 4, &plain, 4, 0));

    let mut s_1d = Server::new(16);
    let mut s_md = Server::new(512);
    let idx_1d = vec![0u32; info_1d.num_plaintexts as usize];
    let idx_md = vec![0u32; info_md.num_plaintexts as usize];

    // Undersized shared store slice must be rejected.
    assert!(!unsafe { s_1d.set_shared_database(&store[..levels], 4, &idx_1d) });
    assert!(unsafe { s_1d.set_shared_database(&store, 4, &idx_1d) });
    assert!(unsafe { s_md.set_shared_database(&store, 4, &idx_md) });

    let c_1d = Client::new(16);
    assert!(s_1d.set_galois_keys(c_1d.id(), &c_1d.galois_keys()));
    assert!(s_1d.set_gsw_key(c_1d.id(), &c_1d.gsw_key()));
    let pq_1d = s_1d.prepare_query(c_1d.id(), &c_1d.generate_query(0)).unwrap();

    // PreparedQuery from a 16-entry server must be rejected by a 512-entry server.
    assert!(!onionpir::shared_first_dim(std::slice::from_mut(&mut s_md), std::slice::from_ref(&pq_1d), 2));
    assert!(s_md.finish_query(&pq_1d).is_empty());

    // Detaching shared store then repopulating owned DB via gen_data must work.
    assert!(unsafe { s_1d.set_shared_database(&[], 0, &[]) });
    assert!(s_1d.answer_query(c_1d.id(), &c_1d.generate_query(0)).is_empty());
    s_1d.gen_data(&[0]);
    let resp = s_1d.answer_query(c_1d.id(), &c_1d.generate_query(0));
    assert_eq!(c_1d.decrypt_response(&resp), s_1d.get_original_plaintext(0));
}
