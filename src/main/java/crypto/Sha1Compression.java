package crypto;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Objects;

/**
 * Implements the SHA-1 compression function using the 80-word message schedule.
 *
 * <p>Each 512-bit block updates five 32-bit chaining words. All additions in the compression and
 * feed-forward operations intentionally wrap modulo 2^32.
 *
 * <p>This class does not perform padding, length tracking or digest serialization.
 *
 * @see <a href="https://www.rfc-editor.org/rfc/rfc3174">RFC 3174, Sections 5 and 6.1</a>
 */
public final class Sha1Compression {

    private Sha1Compression() {}

    /**
     * Processes a single complete SHA-1 block.
     *
     * <p>Neither the supplied state nor the input block is modified.
     *
     * @param state the chaining state before processing the block
     * @param block the 64-byte message block
     * @return the updated chaining state
     * @throws NullPointerException if either input is null
     * @throws IllegalArgumentException if the block is not exactly 64 bytes
     */
    public static Sha1State compress(Sha1State state, byte[] block) {
        Objects.requireNonNull(state, "SHA-1 state cannot be null");
        Objects.requireNonNull(block, "Block cannot be null");

        if (block.length != 64) {
            throw new IllegalArgumentException("SHA-1 block must contain exactly 64 bytes");
        }

        // Decode the original sixteen big-endian words.
        int[] words = new int[80];
        ByteBuffer buffer = ByteBuffer.wrap(block).order(ByteOrder.BIG_ENDIAN);

        for (int t = 0; t < 16; t++) {
            words[t] = buffer.getInt();
        }

        // Expand the message schedule. The one-bit rotation distinguishes SHA-1 from SHA-0.
        for (int t = 16; t < 80; t++) {
            words[t] =
                    Integer.rotateLeft(
                            words[t - 3] ^ words[t - 8] ^ words[t - 14] ^ words[t - 16], 1);
        }

        int a = state.h0();
        int b = state.h1();
        int c = state.h2();
        int d = state.h3();
        int e = state.h4();

        for (int t = 0; t < 80; t++) {
            int function;
            int constant;

            if (t < 20) {
                // Choose: rounds 0-19.
                function = (b & c) | (~b & d);
                constant = 0x5a827999;
            } else if (t < 40) {
                // Parity: rounds 20-39.
                function = b ^ c ^ d;
                constant = 0x6ed9eba1;
            } else if (t < 60) {
                // Majority: rounds 40-59.
                function = (b & c) | (b & d) | (c & d);
                constant = 0x8f1bbcdc;
            } else {
                // Parity: rounds 60-79.
                function = b ^ c ^ d;
                constant = 0xca62c1d6;
            }

            // INTENTIONAL OVERFLOW: SHA-1 additions operate modulo 2^32.
            int temp = Integer.rotateLeft(a, 5) + function + e + constant + words[t];

            e = d;
            d = c;
            c = Integer.rotateLeft(b, 30);
            b = a;
            a = temp;
        }

        // INTENTIONAL OVERFLOW: Feed-forward additions also operate modulo 2^32.
        return new Sha1State(
                state.h0() + a, state.h1() + b, state.h2() + c, state.h3() + d, state.h4() + e);
    }
}
