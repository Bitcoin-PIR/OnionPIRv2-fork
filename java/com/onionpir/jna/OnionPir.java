package com.onionpir.jna;

/**
 * Static utilities and the entry point to the {@link OnionPirLibrary} singleton.
 */
public final class OnionPir {
    private OnionPir() {}

    /** Inspect the compiled-in PIR shape. {@code numEntries==0} → defaults. */
    public static PirParamsInfo.ByValue paramsInfo(long numEntries) {
        return OnionPirLibrary.INSTANCE.onion_params_info(numEntries);
    }

    /**
     * Transform {@code count} plaintexts to NTT form and write them as entries
     * {@code [offset, offset + count)} of a shared store of
     * {@code sharedNumEntries} entries, in the layout
     * {@link OnionPirServer#setSharedDatabase} reads. {@code plaintexts} holds
     * {@code count * N} coefficients in {@code [0, t)}; {@code store} holds
     * {@code coeffValCnt * sharedNumEntries} values.
     *
     * @return {@code true} on success; {@code false} if the range does not fit.
     */
    public static boolean nttIntoSharedStore(long[] store, long sharedNumEntries,
                                             long[] plaintexts, long count, long offset) {
        PirParamsInfo info = paramsInfo(1);
        if (store.length != info.coeffValCnt * sharedNumEntries
                || plaintexts.length != count * info.polyDegree) {
            return false;
        }
        return OnionPirLibrary.INSTANCE.onion_ntt_into_shared_store(
                store, sharedNumEntries, plaintexts, count, offset) != 0;
    }

    /**
     * Copy the buffer payload into a Java {@code byte[]} and free the native
     * allocation. Always do this for {@code OnionBuf.ByValue} returned from
     * the FFI to avoid leaks.
     */
    public static byte[] bufToBytes(OnionBuf.ByValue buf) {
        try {
            if (buf.data == null || buf.len == 0) {
                return new byte[0];
            }
            return buf.data.getByteArray(0, (int) buf.len);
        } finally {
            OnionPirLibrary.INSTANCE.onion_free_buf(buf);
        }
    }
}
