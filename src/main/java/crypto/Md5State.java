package crypto;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.HexFormat;

public record Md5State(int a, int b, int c, int d) {

    // Implements RFC 1321 Section 3.3
    public static Md5State initial() {
        return new Md5State(
                0x67452301,
                0xefcdab89,
                0x98badcfe,
                0x10325476
        );
    }

    public static Md5State fromDigest(String digest) {
        if (digest.length() != 32) {
            throw new IllegalArgumentException(
                    "MD5 digest must contain 32 hexadecimal characters"
            );
        }

        byte[] bytes = HexFormat.of().parseHex(digest);

        ByteBuffer buffer = ByteBuffer.wrap(bytes)
                .order(ByteOrder.LITTLE_ENDIAN);

        return new Md5State(
                buffer.getInt(),
                buffer.getInt(),
                buffer.getInt(),
                buffer.getInt()
        );
    }

    public String toDigest() {

        ByteBuffer buffer = ByteBuffer
                .allocate(16)
                .order(ByteOrder.LITTLE_ENDIAN);

        buffer.putInt(a);
        buffer.putInt(b);
        buffer.putInt(c);
        buffer.putInt(d);

        return HexFormat.of().formatHex(buffer.array());
    }
}