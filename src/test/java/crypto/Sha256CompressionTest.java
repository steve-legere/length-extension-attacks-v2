package crypto;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Random;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class Sha256CompressionTest {

    @Test
    void testSingleBlockCompression() {
        byte[] block = HexFormat.of().parseHex("61626380" + "00".repeat(52) + "0000000000000018");
        byte[] originalBlock = block.clone();

        Sha256State result = Sha256Compression.compress(Sha256State.initial(), block);

        assertArrayEquals(
                HexFormat.of()
                        .parseHex(
                                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
                result.toDigestBytes());
        assertArrayEquals(originalBlock, block);
    }

    @ParameterizedTest
    @CsvSource({
        "'', e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "abc, ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq, 248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        "The quick brown fox jumps over the lazy dog, d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"
    })
    void testKnownVectors(String message, String expectedDigest) {
        assertArrayEquals(
                HexFormat.of().parseHex(expectedDigest),
                hash(message.getBytes(StandardCharsets.US_ASCII)));
    }

    @Test
    void testMillionAReferenceVector() {
        byte[] message = new byte[1_000_000];
        Arrays.fill(message, (byte) 'a');

        assertArrayEquals(
                HexFormat.of()
                        .parseHex(
                                "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"),
                hash(message));
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1, 55, 56, 63, 64, 65, 119, 120, 127, 128, 129, 1024, 4096})
    void testAgainstJavaSha256(int length) throws NoSuchAlgorithmException {
        byte[] message = new byte[length];
        new Random(42).nextBytes(message);

        assertArrayEquals(MessageDigest.getInstance("SHA-256").digest(message), hash(message));
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 63, 65, 128})
    void testInvalidBlockLength(int length) {
        assertThrows(
                IllegalArgumentException.class,
                () -> Sha256Compression.compress(Sha256State.initial(), new byte[length]));
    }

    @Test
    void testNullInputs() {
        assertThrows(
                NullPointerException.class, () -> Sha256Compression.compress(null, new byte[64]));
        assertThrows(
                NullPointerException.class,
                () -> Sha256Compression.compress(Sha256State.initial(), null));
    }

    /** Hashes a complete message using the SHA-256 primitives, without length extension. */
    private static byte[] hash(byte[] message) {
        byte[] padding = Sha256Padding.generate(message.length);
        byte[] padded = Arrays.copyOf(message, message.length + padding.length);
        System.arraycopy(padding, 0, padded, message.length, padding.length);

        Sha256State state = Sha256State.initial();

        for (int offset = 0; offset < padded.length; offset += 64) {
            state =
                    Sha256Compression.compress(
                            state, Arrays.copyOfRange(padded, offset, offset + 64));
        }

        return state.toDigestBytes();
    }
}
