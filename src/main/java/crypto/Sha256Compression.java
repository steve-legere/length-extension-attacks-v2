package crypto;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Objects;

/**
 * Implements the SHA-256 compression function using the 64-word message schedule.
 *
 * <p>Each 512-bit block updates eight 32-bit chaining words. All additions in the schedule,
 * compression rounds and feed-forward intentionally wrap modulo 2^32.
 *
 * @see <a href="https://www.rfc-editor.org/rfc/rfc6234#section-6.2">RFC 6234, Section 6.2</a>
 */
public final class Sha256Compression {

    /** SHA-256 round constants, in specification order. */
    private static final int[] K = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
        0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
        0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
        0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
        0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    };

    private Sha256Compression() {}

    /**
     * Processes a single SHA-256 message block without modifying its inputs.
     *
     * @param state the chaining state before compression
     * @param block the complete 64-byte message block
     * @return the updated chaining state
     * @throws NullPointerException if either input is null
     * @throws IllegalArgumentException if the block is not exactly 64 bytes
     */
    public static Sha256State compress(Sha256State state, byte[] block) {
        Objects.requireNonNull(state, "SHA-256 state cannot be null");
        Objects.requireNonNull(block, "Block cannot be null");
        if (block.length != 64) {
            throw new IllegalArgumentException("SHA-256 block must contain exactly 64 bytes");
        }

        int[] words = new int[64];
        ByteBuffer buffer = ByteBuffer.wrap(block).order(ByteOrder.BIG_ENDIAN);
        for (int t = 0; t < 16; t++) {
            words[t] = buffer.getInt();
        }

        // Expand the sixteen original words using the small-sigma functions.
        for (int t = 16; t < 64; t++) {
            // INTENTIONAL OVERFLOW: Schedule additions operate modulo 2^32.
            words[t] =
                    smallSigma1(words[t - 2])
                            + words[t - 7]
                            + smallSigma0(words[t - 15])
                            + words[t - 16];
        }

        int a = state.h0();
        int b = state.h1();
        int c = state.h2();
        int d = state.h3();
        int e = state.h4();
        int f = state.h5();
        int g = state.h6();
        int h = state.h7();

        for (int t = 0; t < 64; t++) {
            // INTENTIONAL OVERFLOW: Round additions operate modulo 2^32.
            int t1 = h + bigSigma1(e) + choose(e, f, g) + K[t] + words[t];
            int t2 = bigSigma0(a) + majority(a, b, c);

            h = g;
            g = f;
            f = e;
            e = d + t1;
            d = c;
            c = b;
            b = a;
            a = t1 + t2;
        }

        // INTENTIONAL OVERFLOW: Feed-forward additions operate modulo 2^32.
        return new Sha256State(
                state.h0() + a,
                state.h1() + b,
                state.h2() + c,
                state.h3() + d,
                state.h4() + e,
                state.h5() + f,
                state.h6() + g,
                state.h7() + h);
    }

    /** Selects bits from y or z according to x (Ch in the specification). */
    private static int choose(int x, int y, int z) {
        return (x & y) ^ (~x & z);
    }

    /** Returns the bitwise majority of x, y and z (Maj). */
    private static int majority(int x, int y, int z) {
        return (x & y) ^ (x & z) ^ (y & z);
    }

    /** Computes the uppercase Sigma0 function used in the compression rounds. */
    private static int bigSigma0(int x) {
        return Integer.rotateRight(x, 2) ^ Integer.rotateRight(x, 13) ^ Integer.rotateRight(x, 22);
    }

    /** Computes the uppercase Sigma1 function used in the compression rounds. */
    private static int bigSigma1(int x) {
        return Integer.rotateRight(x, 6) ^ Integer.rotateRight(x, 11) ^ Integer.rotateRight(x, 25);
    }

    /** Computes the lowercase sigma0 function used in the schedule expansion. */
    private static int smallSigma0(int x) {
        return Integer.rotateRight(x, 7) ^ Integer.rotateRight(x, 18) ^ (x >>> 3);
    }

    /** Computes the lowercase sigma1 function used in the schedule expansion. */
    private static int smallSigma1(int x) {
        return Integer.rotateRight(x, 17) ^ Integer.rotateRight(x, 19) ^ (x >>> 10);
    }
}
