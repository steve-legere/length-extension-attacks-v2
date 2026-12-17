package crypto;

import static org.junit.jupiter.api.Assertions.*;

import java.util.HexFormat;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class Sha1StateTest {

    private static final String ABC_DIGEST = "a9993e364706816aba3e25717850c26c9cd0d89d";

    @Test
    void testInitialState() {
        assertArrayEquals(
                HexFormat.of().parseHex("67452301efcdab8998badcfe10325476c3d2e1f0"),
                Sha1State.initial().toDigestBytes());
    }

    @Test
    void testFromDigestBytes() {
        Sha1State state = Sha1State.fromDigestBytes(HexFormat.of().parseHex(ABC_DIGEST));

        assertEquals(0xa9993e36, state.h0());
        assertEquals(0x4706816a, state.h1());
        assertEquals(0xba3e2571, state.h2());
        assertEquals(0x7850c26c, state.h3());
        assertEquals(0x9cd0d89d, state.h4());
    }

    @Test
    void testToDigestBytes() {
        Sha1State state = new Sha1State(0x01234567, 0x89abcdef, 0x80000000, 0xffffffff, 0);

        assertArrayEquals(
                HexFormat.of().parseHex("0123456789abcdef80000000ffffffff00000000"),
                state.toDigestBytes());
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "0000000000000000000000000000000000000000",
                "ffffffffffffffffffffffffffffffffffffffff",
                ABC_DIGEST
            })
    void testRoundTrip(String hex) {
        byte[] digest = HexFormat.of().parseHex(hex);
        assertArrayEquals(digest, Sha1State.fromDigestBytes(digest).toDigestBytes());
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 16, 19, 21, 32})
    void testInvalidDigestLength(int length) {
        assertThrows(
                IllegalArgumentException.class, () -> Sha1State.fromDigestBytes(new byte[length]));
    }

    @Test
    void testNullDigest() {
        assertThrows(NullPointerException.class, () -> Sha1State.fromDigestBytes(null));
    }

    @Test
    void testInputIndependence() {
        byte[] digest = HexFormat.of().parseHex(ABC_DIGEST);
        Sha1State state = Sha1State.fromDigestBytes(digest);

        digest[0] = 0;

        assertArrayEquals(HexFormat.of().parseHex(ABC_DIGEST), state.toDigestBytes());
    }

    @Test
    void testOutputIndependence() {
        Sha1State state = Sha1State.fromDigestBytes(HexFormat.of().parseHex(ABC_DIGEST));
        byte[] digest = state.toDigestBytes();

        digest[0] = 0;

        assertArrayEquals(HexFormat.of().parseHex(ABC_DIGEST), state.toDigestBytes());
    }
}
