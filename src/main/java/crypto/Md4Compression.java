package crypto;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Objects;

/**
 * Implements the MD4 compression function defined in RFC 1320, Section 3.4.
 *
 * <p>Each 512-bit block updates four 32-bit chaining words through three rounds of sixteen
 * operations. Signed Java integers preserve the required unsigned word patterns, with additions
 * intentionally wrapping modulo 2^32.
 *
 * @see <a href="https://www.rfc-editor.org/rfc/rfc1320#section-3.4">RFC 1320, Section 3.4</a>
 */
public final class Md4Compression {

    private static final int ROUND_2_CONSTANT = 0x5a827999;
    private static final int ROUND_3_CONSTANT = 0x6ed9eba1;

    /** Starting word index for each group of four operations in round three. */
    private static final int[] ROUND_3_GROUP_ORDER = {0, 2, 1, 3};

    private Md4Compression() {}

    /**
     * Processes a single MD4 message block without modifying its inputs.
     *
     * @param state the chaining state before compression
     * @param block a complete 64-byte message block
     * @return the updated chaining state
     * @throws NullPointerException if either input is null
     * @throws IllegalArgumentException if the block is not exactly 64 bytes
     */
    public static Md4State compress(Md4State state, byte[] block) {
        Objects.requireNonNull(state, "MD4 state cannot be null");
        Objects.requireNonNull(block, "Block cannot be null");

        if (block.length != 64) {
            throw new IllegalArgumentException("MD4 block must contain exactly 64 bytes");
        }

        // Decode the sixteen 32-bit message words in little-endian order.
        int[] words = new int[16];
        ByteBuffer buffer = ByteBuffer.wrap(block).order(ByteOrder.LITTLE_ENDIAN);
        for (int i = 0; i < words.length; i++) {
            words[i] = buffer.getInt();
        }

        int a = state.a();
        int b = state.b();
        int c = state.c();
        int d = state.d();

        // INTENTIONAL OVERFLOW: Every round addition operates modulo 2^32.
        // Round 1: F, sequential message word order, no additive constant.
        for (int k = 0; k < 16; k += 4) {
            a = Integer.rotateLeft(a + f(b, c, d) + words[k], 3);
            d = Integer.rotateLeft(d + f(a, b, c) + words[k + 1], 7);
            c = Integer.rotateLeft(c + f(d, a, b) + words[k + 2], 11);
            b = Integer.rotateLeft(b + f(c, d, a) + words[k + 3], 19);
        }

        // Round 2: G, message word stride of four, round two constant.
        for (int k = 0; k < 4; k++) {
            a = Integer.rotateLeft(a + g(b, c, d) + words[k] + ROUND_2_CONSTANT, 3);
            d = Integer.rotateLeft(d + g(a, b, c) + words[k + 4] + ROUND_2_CONSTANT, 5);
            c = Integer.rotateLeft(c + g(d, a, b) + words[k + 8] + ROUND_2_CONSTANT, 9);
            b = Integer.rotateLeft(b + g(c, d, a) + words[k + 12] + ROUND_2_CONSTANT, 13);
        }

        // Round 3: H, RFC 1320 word order, round three constant.
        for (int k : ROUND_3_GROUP_ORDER) {
            a = Integer.rotateLeft(a + h(b, c, d) + words[k] + ROUND_3_CONSTANT, 3);
            d = Integer.rotateLeft(d + h(a, b, c) + words[k + 8] + ROUND_3_CONSTANT, 9);
            c = Integer.rotateLeft(c + h(d, a, b) + words[k + 4] + ROUND_3_CONSTANT, 11);
            b = Integer.rotateLeft(b + h(c, d, a) + words[k + 12] + ROUND_3_CONSTANT, 15);
        }

        // INTENTIONAL OVERFLOW: Feed-forward additions operate modulo 2^32.
        return new Md4State(state.a() + a, state.b() + b, state.c() + c, state.d() + d);
    }

    /** Selects bits from y or z according to x (F in the specification). */
    private static int f(int x, int y, int z) {
        return (x & y) | (~x & z);
    }

    /** Returns the bitwise majority of x, y and z (G in the specification). */
    private static int g(int x, int y, int z) {
        return (x & y) | (x & z) | (y & z);
    }

    /** Returns the bitwise parity of the three inputs (H in the specification). */
    private static int h(int x, int y, int z) {
        return x ^ y ^ z;
    }
}
