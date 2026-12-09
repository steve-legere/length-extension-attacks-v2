package crypto;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Implements the MD5 compression function defined in RFC 1321, Section 3.4.
 *
 * <p>The compression function transforms a 128-bit chaining state and a 512-bit message block into
 * an updated 128-bit chaining state through 64 operations distributed across four rounds.
 *
 * <p>MD5 requires unsigned 32-bit modular arithmetic. Java's signed integer representation and
 * defined wraparound behaviour are intentionally used to implement arithmetic modulo 2^32.
 *
 * <p>This class is stateless and does not perform message padding, message length tracking, or
 * digest serialization.
 *
 * @see <a href="https://www.rfc-editor.org/rfc/rfc1321">RFC 1321</a>
 */
public final class Md5Compression {

    /**
     * The 64 additive constants used by the MD5 compression function.
     *
     * <p>Each constant is derived by taking the floor of 2^32 multiplied by the absolute value of
     * sin(i + 1), where i is the zero-based operation index and the angle is in radians.
     *
     * <p>Values are stored as signed Java integers while preserving their unsigned 32-bit
     * representations.
     */
    private static final int[] ROUND_CONSTANTS = {
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
        0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
        0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
        0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
        0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05,
        0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
        0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
        0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391
    };

    /**
     * The circular left rotation distances for each of the 64 MD5 compression operations, organized
     * into four rounds of 16 operations.
     */
    private static final int[] ROTATION_DISTANCES = {
        7, 12, 17, 22, 7, 12, 17, 22,
        7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20,
        5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23,
        4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21,
        6, 10, 15, 21, 6, 10, 15, 21
    };

    /** Prevents instantiation of this stateless utility class. */
    private Md5Compression() {}

    /**
     * Returns the additive constant for a specified MD5 compression operation.
     *
     * @param step the zero-based operation index, from 0 to 63
     * @return the corresponding 32-bit additive constant
     * @throws IndexOutOfBoundsException if the operation index is invalid
     */
    static int roundConstant(int step) {
        return ROUND_CONSTANTS[step];
    }

    /**
     * Returns the circular left rotation distance for a specified MD5 compression operation.
     *
     * @param step the zero-based operation index, from 0 to 63
     * @return the rotation distance in bits
     * @throws IndexOutOfBoundsException if the operation index is invalid
     */
    static int rotationDistance(int step) {
        return ROTATION_DISTANCES[step];
    }

    /**
     * Computes the MD5 auxiliary function F, used during the first round.
     *
     * <p>For each bit position, selects the corresponding bit from y when the bit in x is set, or
     * from z otherwise.
     *
     * @param x the first 32-bit input word
     * @param y the second 32-bit input word
     * @param z the third 32-bit input word
     * @return the resulting 32-bit word
     */
    static int f(int x, int y, int z) {
        return (x & y) | (~x & z);
    }

    /**
     * Computes the MD5 auxiliary function G, used during the second round.
     *
     * <p>For each bit position, selects the corresponding bit from x when the bit in z is set, or
     * from y otherwise.
     *
     * @param x the first 32-bit input word
     * @param y the second 32-bit input word
     * @param z the third 32-bit input word
     * @return the resulting 32-bit word
     */
    static int g(int x, int y, int z) {
        return (x & z) | (y & ~z);
    }

    /**
     * Computes the MD5 auxiliary function H, used during the third round.
     *
     * <p>Computes the bitwise parity of the three input words using XOR.
     *
     * @param x the first 32-bit input word
     * @param y the second 32-bit input word
     * @param z the third 32-bit input word
     * @return the resulting 32-bit word
     */
    static int h(int x, int y, int z) {
        return x ^ y ^ z;
    }

    /**
     * Computes the MD5 auxiliary function I, used during the fourth round.
     *
     * <p>Performs a nonlinear Boolean transformation using bitwise XOR, OR, and NOT operations.
     *
     * @param x the first 32-bit input word
     * @param y the second 32-bit input word
     * @param z the third 32-bit input word
     * @return the resulting 32-bit word
     */
    static int i(int x, int y, int z) {
        return y ^ (x | ~z);
    }

    /**
     * Processes a single 512-bit message block using the supplied MD5 chaining state.
     *
     * <p>The block is decoded into sixteen little-endian 32-bit words and processed through the
     * four MD5 compression rounds. The resulting working registers are added to the original state
     * to produce the updated chaining state.
     *
     * <p>All 32-bit additions within the compression rounds and final feed-forward operation
     * intentionally wrap modulo 2^32.
     *
     * <p>Neither the supplied state nor the message block is modified.
     *
     * @param state the chaining state before processing the block
     * @param block a complete 64-byte message block
     * @return the updated MD5 chaining state
     * @throws IllegalArgumentException if the block is not exactly 64 bytes
     * @throws NullPointerException if the state or block is null
     */
    public static Md5State compress(Md5State state, byte[] block) {

        if (block.length != 64) {
            throw new IllegalArgumentException("MD5 block must contain exactly 64 bytes");
        }

        // Decode the 512-bit block into sixteen little-endian 32-bit words.
        int[] words = new int[16];

        ByteBuffer buffer = ByteBuffer.wrap(block).order(ByteOrder.LITTLE_ENDIAN);

        for (int j = 0; j < words.length; j++) {
            words[j] = buffer.getInt();
        }

        // Initialize working registers from the supplied chaining state.
        int a = state.a();
        int b = state.b();
        int c = state.c();
        int d = state.d();

        // Perform four rounds of sixteen compression operations.
        for (int step = 0; step < 64; step++) {
            int function;
            int wordIndex;

            if (step < 16) {
                // Round 1: function F.
                function = f(b, c, d);
                wordIndex = step;
            } else if (step < 32) {
                // Round 2: function G.
                function = g(b, c, d);
                wordIndex = (5 * step + 1) % 16;
            } else if (step < 48) {
                // Round 3: function H.
                function = h(b, c, d);
                wordIndex = (3 * step + 5) % 16;
            } else {
                // Round 4: function I.
                function = i(b, c, d);
                wordIndex = (7 * step) % 16;
            }

            // INTENTIONAL OVERFLOW: All additions in this expression
            // are performed modulo 2^32, as required by RFC 1321.
            // Java's int wraparound provides the required behaviour.
            int nextB =
                    b
                            + Integer.rotateLeft(
                                    a + function + roundConstant(step) + words[wordIndex],
                                    rotationDistance(step));

            // Permute the working registers for the next operation.
            a = d;
            d = c;
            c = b;
            b = nextB;
        }

        // INTENTIONAL OVERFLOW: The feed-forward operation adds each
        // working register to its original state word modulo 2^32.
        return new Md5State(state.a() + a, state.b() + b, state.c() + c, state.d() + d);
    }
}
