package crypto;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.HexFormat;

/**
 * Represents the immutable 128-bit internal chaining state of MD5.
 *
 * <p>The state consists of four 32-bit words. Although Java represents these words using signed
 * integers, their underlying bit patterns correspond directly to MD5's unsigned 32-bit words.
 *
 * <p>MD5 serializes each state word in little-endian byte order.
 *
 * @param a the first 32-bit state word
 * @param b the second 32-bit state word
 * @param c the third 32-bit state word
 * @param d the fourth 32-bit state word
 * @see <a href="https://www.rfc-editor.org/rfc/rfc1321">RFC 1321</a>
 */
public record Md5State(int a, int b, int c, int d) {

    /**
     * Creates an MD5 state initialized with the standard initialization vector defined in RFC 1321,
     * Section 3.3.
     *
     * @return the initial MD5 chaining state
     */
    public static Md5State initial() {
        return new Md5State(0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476);
    }

    /**
     * Reconstructs the internal MD5 chaining state from a hexadecimal digest.
     *
     * <p>Each consecutive group of four digest bytes is interpreted as a little-endian 32-bit state
     * word.
     *
     * @param digest a 32-character hexadecimal MD5 digest
     * @return the reconstructed MD5 state
     * @throws IllegalArgumentException if the digest has an invalid length or contains
     *     non-hexadecimal characters
     * @throws NullPointerException if the digest is null
     */
    public static Md5State fromDigest(String digest) {

        if (digest.length() != 32) {
            throw new IllegalArgumentException("MD5 digest must contain 32 hexadecimal characters");
        }

        byte[] bytes = HexFormat.of().parseHex(digest);

        ByteBuffer buffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);

        return new Md5State(buffer.getInt(), buffer.getInt(), buffer.getInt(), buffer.getInt());
    }

    /**
     * Serializes the current MD5 state into its hexadecimal representation.
     *
     * <p>Each state word is encoded in little-endian byte order, producing a 16-byte value
     * represented by 32 hexadecimal characters.
     *
     * @return the lowercase hexadecimal representation of the current state
     */
    public String toDigest() {

        ByteBuffer buffer = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);

        buffer.putInt(a);
        buffer.putInt(b);
        buffer.putInt(c);
        buffer.putInt(d);

        return HexFormat.of().formatHex(buffer.array());
    }
}
