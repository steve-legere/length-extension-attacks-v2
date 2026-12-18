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

class Sha512CompressionTest {

    @Test
    void testSingleBlockCompression() {
        byte[] block =
                HexFormat.of()
                        .parseHex(
                                "61626380" + "00".repeat(108) + "00000000000000000000000000000018");
        byte[] originalBlock = block.clone();

        Sha512State result = Sha512Compression.compress(Sha512State.initial(), block);

        assertArrayEquals(
                HexFormat.of()
                        .parseHex(
                                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"),
                result.toDigestBytes());
        assertArrayEquals(originalBlock, block);
    }

    @ParameterizedTest
    @CsvSource({
        "'', cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
        "abc, ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu, 8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
        "The quick brown fox jumps over the lazy dog, 07e547d9586f6a73f73fbac0435ed76951218fb7d0c8d788a309d785436bbb642e93a252a954f23912547d1e8a3b5ed6e1bfd7097821233fa0538f3db854fee6"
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
                                "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973ebde0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b"),
                hash(message));
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1, 110, 111, 112, 127, 128, 129, 239, 240, 255, 256, 257, 1024, 4096})
    void testAgainstJavaSha512(int length) throws NoSuchAlgorithmException {
        byte[] message = new byte[length];
        new Random(42).nextBytes(message);

        assertArrayEquals(MessageDigest.getInstance("SHA-512").digest(message), hash(message));
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 64, 127, 129, 256})
    void testInvalidBlockLength(int length) {
        assertThrows(
                IllegalArgumentException.class,
                () -> Sha512Compression.compress(Sha512State.initial(), new byte[length]));
    }

    @Test
    void testNullInputs() {
        assertThrows(
                NullPointerException.class, () -> Sha512Compression.compress(null, new byte[128]));
        assertThrows(
                NullPointerException.class,
                () -> Sha512Compression.compress(Sha512State.initial(), null));
    }

    /** Hashes a complete message using the SHA-512 primitives, without length extension. */
    private static byte[] hash(byte[] message) {
        byte[] padding = Sha512Padding.generate(message.length);
        byte[] padded = Arrays.copyOf(message, message.length + padding.length);
        System.arraycopy(padding, 0, padded, message.length, padding.length);

        Sha512State state = Sha512State.initial();

        for (int offset = 0; offset < padded.length; offset += 128) {
            state =
                    Sha512Compression.compress(
                            state, Arrays.copyOfRange(padded, offset, offset + 128));
        }

        return state.toDigestBytes();
    }
}
