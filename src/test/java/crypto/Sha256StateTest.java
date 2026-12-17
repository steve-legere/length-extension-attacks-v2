package crypto;

import static org.junit.jupiter.api.Assertions.*;

import java.util.HexFormat;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class Sha256StateTest {

    private static final String ABC_DIGEST =
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    @Test
    void testInitialState() {
        assertArrayEquals(
                HexFormat.of()
                        .parseHex(
                                "6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19"),
                Sha256State.initial().toDigestBytes());
    }

    @Test
    void testFromDigestBytes() {
        Sha256State state = Sha256State.fromDigestBytes(HexFormat.of().parseHex(ABC_DIGEST));

        assertEquals(0xba7816bf, state.h0());
        assertEquals(0x8f01cfea, state.h1());
        assertEquals(0x414140de, state.h2());
        assertEquals(0x5dae2223, state.h3());
        assertEquals(0xb00361a3, state.h4());
        assertEquals(0x96177a9c, state.h5());
        assertEquals(0xb410ff61, state.h6());
        assertEquals(0xf20015ad, state.h7());
    }

    @Test
    void testToDigestBytes() {
        Sha256State state =
                new Sha256State(
                        0x01234567,
                        0x89abcdef,
                        0x80000000,
                        0xffffffff,
                        0,
                        0x11223344,
                        0x55667788,
                        0x99aabbcc);

        assertArrayEquals(
                HexFormat.of()
                        .parseHex(
                                "0123456789abcdef80000000ffffffff00000000112233445566778899aabbcc"),
                state.toDigestBytes());
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "0000000000000000000000000000000000000000000000000000000000000000",
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                ABC_DIGEST
            })
    void testRoundTrip(String hex) {
        byte[] digest = HexFormat.of().parseHex(hex);
        assertArrayEquals(digest, Sha256State.fromDigestBytes(digest).toDigestBytes());
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 16, 20, 31, 33, 64})
    void testInvalidDigestLength(int length) {
        assertThrows(
                IllegalArgumentException.class,
                () -> Sha256State.fromDigestBytes(new byte[length]));
    }

    @Test
    void testNullDigest() {
        assertThrows(NullPointerException.class, () -> Sha256State.fromDigestBytes(null));
    }

    @Test
    void testInputIndependence() {
        byte[] digest = HexFormat.of().parseHex(ABC_DIGEST);
        Sha256State state = Sha256State.fromDigestBytes(digest);

        digest[0] = 0;

        assertArrayEquals(HexFormat.of().parseHex(ABC_DIGEST), state.toDigestBytes());
    }

    @Test
    void testOutputIndependence() {
        Sha256State state = Sha256State.fromDigestBytes(HexFormat.of().parseHex(ABC_DIGEST));
        byte[] digest = state.toDigestBytes();

        digest[0] = 0;

        assertArrayEquals(HexFormat.of().parseHex(ABC_DIGEST), state.toDigestBytes());
    }
}
