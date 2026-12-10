// Indirect DB mode via Java JNA. Java mirror of the Rust
// shared_database_and_batch_path test (without the batch path).

import com.onionpir.jna.OnionPir;
import com.onionpir.jna.OnionPirClient;
import com.onionpir.jna.OnionPirServer;
import com.onionpir.jna.PirParamsInfo;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

public class SharedDatabaseTest {
    public static void main(String[] args) {
        // A small database: the store is numPt * coeffValCnt longs.
        final long SMALL_DB = 1024L;
        PirParamsInfo info = OnionPir.paramsInfo(SMALL_DB);
        int numPt = (int) info.numPlaintexts;
        int n = (int) info.polyDegree;
        long ptIdx = 12L;

        // Deterministic plaintexts below 2^14 (below every plaintext modulus).
        long[] plain = new long[numPt * n];
        long state = 0x9e3779b97f4a7c15L;
        for (int i = 0; i < plain.length; i++) {
            state = state * 6364136223846793005L + 1442695040888963407L;
            plain[i] = (state >>> 33) % (1L << 14);
        }

        // The decrypted form of plaintext ptIdx: [u32 N][u64 coeff]...
        ByteBuffer want = ByteBuffer.allocate(4 + n * 8).order(ByteOrder.LITTLE_ENDIAN);
        want.putInt(n);
        for (int i = 0; i < n; i++) want.putLong(plain[(int) ptIdx * n + i]);

        // The store, with the entries in reverse order.
        long[] store = new long[(int) info.coeffValCnt * numPt];
        int[] indexTable = new int[numPt];
        for (int pt = 0; pt < numPt; pt++) {
            indexTable[pt] = numPt - 1 - pt;
            long[] one = Arrays.copyOfRange(plain, pt * n, (pt + 1) * n);
            if (!OnionPir.nttIntoSharedStore(store, numPt, one, 1, indexTable[pt])) {
                System.err.println("nttIntoSharedStore failed"); System.exit(1);
            }
        }
        if (OnionPir.nttIntoSharedStore(store, numPt, Arrays.copyOfRange(plain, 0, n), 1, numPt)) {
            System.err.println("an entry beyond the store was accepted"); System.exit(1);
        }

        try (OnionPirServer direct = new OnionPirServer(SMALL_DB);
             OnionPirServer shared = new OnionPirServer(SMALL_DB);
             OnionPirClient c = new OnionPirClient(SMALL_DB)) {
            if (!direct.pushPlaintexts(plain, numPt, 0, null)) {
                System.err.println("pushPlaintexts failed"); System.exit(1);
            }
            if (!shared.setSharedDatabase(store, numPt, indexTable)) {
                System.err.println("setSharedDatabase failed"); System.exit(1);
            }
            long id = c.id();
            byte[] galois = c.galoisKeys();
            byte[] gsw = c.gswKey();
            if (!direct.setGaloisKeys(id, galois) || !direct.setGswKey(id, gsw)
                    || !shared.setGaloisKeys(id, galois) || !shared.setGswKey(id, gsw)) {
                System.err.println("key registration failed"); System.exit(1);
            }
            if (shared.setGswKey(id, galois)) {
                System.err.println("a blob of the wrong kind was accepted"); System.exit(1);
            }
            byte[] q = c.generateQuery(ptIdx);
            byte[] fromDirect = direct.answerQuery(id, q);
            byte[] fromShared = shared.answerQuery(id, q);
            if (!Arrays.equals(fromDirect, fromShared)) {
                System.err.println("shared store and direct table answer differently"); System.exit(1);
            }
            if (!Arrays.equals(c.decryptResponse(fromShared), want.array())) {
                System.err.println("shared-DB PIR != pushed plaintext"); System.exit(1);
            }
        }

        System.out.println("Shared database: OK");
    }
}
