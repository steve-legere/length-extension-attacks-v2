package crypto;

import static org.junit.jupiter.api.Assertions.*;

import java.util.HexFormat;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class Sha512StateTest {

    private static final String ABC_DIGEST =
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";

    @Test
    void testInitialState() {
        assertArrayEquals(
                HexFormat.of()
                        .parseHex(
                                "6a09e667f3bcc908bb67ae8584caa73b3c6ef372fe94f82ba54ff53a5f1d36f1510e527fade682d19b05688c2b3e6c1f1f83d9abfb41bd6b5be0cd19137e2179"),
                Sha512State.initial().toDigestBytes());
    }

    @Test
    void testFromDigestBytes() {
        Sha512State state = Sha512State.fromDigestBytes(HexFormat.of().parseHex(ABC_DIGEST));

        assertEquals(0xddaf35a193617abaL, state.h0());
        assertEquals(0xcc417349ae204131L, state.h1());
        assertEquals(0x12e6fa4e89a97ea2L, state.h2());
        assertEquals(0x0a9eeee64b55d39aL, state.h3());
        assertEquals(0x2192992a274fc1a8L, state.h4());
        assertEquals(0x36ba3c23a3feebbdL, state.h5());
        assertEquals(0x454d4423643ce80eL, state.h6());
        assertEquals(0x2a9ac94fa54ca49fL, state.h7());
    }

    @Test
    void testToDigestBytes() {
        Sha512State state =
                new Sha512State(
                        0x0123456789abcdefL,
                        0x89abcdef01234567L,
                        0x8000000000000000L,
                        0xffffffffffffffffL,
                        0x0000000000000000L,
                        0x1122334455667788L,
                        0x5566778899aabbccL,
                        0x99aabbccddeeff00L);

        assertArrayEquals(
                HexFormat.of()
                        .parseHex(
                                "0123456789abcdef89abcdef012345678000000000000000ffffffffffffffff000000000000000011223344556677885566778899aabbcc99aabbccddeeff00"),
                state.toDigestBytes());
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                ABC_DIGEST
            })
    void testRoundTrip(String hex) {
        byte[] digest = HexFormat.of().parseHex(hex);
        assertArrayEquals(digest, Sha512State.fromDigestBytes(digest).toDigestBytes());
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 16, 20, 32, 63, 65, 128})
    void testInvalidDigestLength(int length) {
        assertThrows(
                IllegalArgumentException.class,
                () -> Sha512State.fromDigestBytes(new byte[length]));
    }

    @Test
    void testNullDigest() {
        assertThrows(NullPointerException.class, () -> Sha512State.fromDigestBytes(null));
    }

    @Test
    void testInputIndependence() {
        byte[] digest = HexFormat.of().parseHex(ABC_DIGEST);
        Sha512State state = Sha512State.fromDigestBytes(digest);

        digest[0] = 0;

        assertArrayEquals(HexFormat.of().parseHex(ABC_DIGEST), state.toDigestBytes());
    }

    @Test
    void testOutputIndependence() {
        Sha512State state = Sha512State.fromDigestBytes(HexFormat.of().parseHex(ABC_DIGEST));
        byte[] digest = state.toDigestBytes();

        digest[0] = 0;

        assertArrayEquals(HexFormat.of().parseHex(ABC_DIGEST), state.toDigestBytes());
    }
}
