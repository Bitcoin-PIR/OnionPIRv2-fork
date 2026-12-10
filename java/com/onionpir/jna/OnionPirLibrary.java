package com.onionpir.jna;

import com.sun.jna.Library;
import com.sun.jna.Native;
import com.sun.jna.Pointer;

/**
 * Raw JNA declarations for every {@code extern "C"} function in
 * {@code src/includes/onion_ffi.h}.
 *
 * <p>The native library name is {@code "onionpir"}, which JNA resolves to
 * {@code libonionpir.so} (Linux) or {@code libonionpir.dylib} (macOS). Build with:
 * <pre>
 * mkdir build-shared && cd build-shared
 * cmake .. -DONIONPIR_BUILD_FFI=ON -DONIONPIR_BUILD_SHARED=ON
 * make -j$(nproc)
 * </pre>
 * and either:
 * <ul>
 *   <li>set {@code -Djna.library.path=/abs/path/to/build-shared} at JVM launch, or</li>
 *   <li>set {@code DYLD_LIBRARY_PATH} (macOS) / {@code LD_LIBRARY_PATH} (Linux).</li>
 * </ul>
 */
public interface OnionPirLibrary extends Library {

    OnionPirLibrary INSTANCE = Native.load("onionpir", OnionPirLibrary.class);

    // ── Buffer management ────────────────────────────────────────────────

    void onion_free_buf(OnionBuf.ByValue buf);

    // ── Params ───────────────────────────────────────────────────────────

    PirParamsInfo.ByValue onion_params_info(long num_entries);

    // ── Client ───────────────────────────────────────────────────────────

    Pointer onion_client_new(long num_entries);
    void    onion_client_free(Pointer h);
    long    onion_client_id(Pointer h);

    Pointer onion_client_new_from_sk(long num_entries, long client_id,
                                     byte[] sk_data, long sk_len);
    OnionBuf.ByValue onion_client_export_secret_key(Pointer h);

    OnionBuf.ByValue onion_client_galois_keys(Pointer h);
    OnionBuf.ByValue onion_client_gsw_key(Pointer h);
    OnionBuf.ByValue onion_client_generate_query(Pointer h, long pt_idx);
    OnionBuf.ByValue onion_client_decrypt_response(Pointer h, byte[] response, long response_len);

    // ── Server ───────────────────────────────────────────────────────────

    Pointer onion_server_new(long num_entries);
    void    onion_server_free(Pointer h);

    void onion_server_gen_data(Pointer h, long[] record_indices, long num_indices);
    int  onion_server_push_plaintexts(Pointer h, long[] plaintexts,
                                       long count, long offset,
                                       long[] record_indices,
                                       long num_record_indices);
    OnionBuf.ByValue onion_server_get_original_plaintext(Pointer h, long pt_idx);

    // Both return 1 on success, 0 if the blob is malformed (nothing is stored).
    int onion_server_set_galois_keys(Pointer h, long client_id, byte[] data, long len);
    int onion_server_set_gsw_key   (Pointer h, long client_id, byte[] data, long len);

    OnionBuf.ByValue onion_server_answer_query(Pointer h, long client_id,
                                               byte[] query, long query_len);

    int onion_server_save_db(Pointer h, String path);
    int onion_server_load_db(Pointer h, String path);
    int onion_server_load_db_from_borrowed(Pointer h, byte[] data, long len);

    // ── SharedKeyStore ───────────────────────────────────────────────────

    Pointer onion_key_store_new();
    void    onion_key_store_free(Pointer h);
    int     onion_key_store_set_galois_keys(Pointer h, long client_id,
                                            byte[] data, long len);
    int     onion_key_store_set_gsw_key(Pointer h, long client_id,
                                        byte[] data, long len);
    int     onion_key_store_has_client(Pointer h, long client_id);
    void    onion_key_store_remove(Pointer h, long client_id);
    long    onion_key_store_size(Pointer h);
    void    onion_server_set_key_store(Pointer server, Pointer store);

    // ── QueryQueue ───────────────────────────────────────────────────────

    Pointer onion_queue_new(Pointer server);
    void    onion_queue_free(Pointer h);
    void    onion_queue_stop(Pointer h);
    long    onion_queue_submit(Pointer h, long client_id,
                               byte[] query, long query_len);
    int     onion_queue_status(Pointer h, long ticket);
    OnionBuf.ByValue onion_queue_result(Pointer h, long ticket);

    // store + index_table use raw Pointers (typically backed by JNA Memory)
    // so the C++ side can keep stable pointers across queries. Java arrays
    // (long[], int[]) are only pinned for the duration of one call.
    int onion_server_set_shared_database(Pointer h,
                                         Pointer store,
                                         long shared_num_entries,
                                         Pointer index_table,
                                         long index_table_len);

    // NTT `count` plaintexts into entries [offset, offset + count) of a shared
    // store of shared_num_entries entries. Returns 1 on success.
    int onion_ntt_into_shared_store(long[] store, long shared_num_entries,
                                    long[] plaintexts, long count, long offset);
}
