package crypto;

import static org.junit.jupiter.api.Assertions.*;

import java.util.HexFormat;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class Md4StateTest {

    private static final String ABC_DIGEST = "a448017aaf21d8525fc10ae87aa6729d";

    @Test
    void testInitialState() {
        assertArrayEquals(
                HexFormat.of().parseHex("0123456789abcdeffedcba9876543210"),
                Md4State.initial().toDigestBytes());
    }

    @Test
    void testFromDigestBytes() {
        Md4State state = Md4State.fromDigestBytes(HexFormat.of().parseHex(ABC_DIGEST));

        assertEquals(0x7a0148a4, state.a());
        assertEquals(0x52d821af, state.b());
        assertEquals(0xe80ac15f, state.c());
        assertEquals(0x9d72a67a, state.d());
    }

    @Test
    void testToDigestBytes() {
        Md4State state = new Md4State(0x01234567, 0x89abcdef, 0x80000000, 0xffffffff);

        assertArrayEquals(
                HexFormat.of().parseHex("67452301efcdab8900000080ffffffff"), state.toDigestBytes());
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "00000000000000000000000000000000",
                "ffffffffffffffffffffffffffffffff",
                ABC_DIGEST
            })
    void testRoundTrip(String hex) {
        byte[] digest = HexFormat.of().parseHex(hex);
        assertArrayEquals(digest, Md4State.fromDigestBytes(digest).toDigestBytes());
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 15, 17, 20, 32, 64})
    void testInvalidDigestLength(int length) {
        assertThrows(
                IllegalArgumentException.class, () -> Md4State.fromDigestBytes(new byte[length]));
    }

    @Test
    void testNullDigest() {
        assertThrows(NullPointerException.class, () -> Md4State.fromDigestBytes(null));
    }

    @Test
    void testInputIndependence() {
        byte[] digest = HexFormat.of().parseHex(ABC_DIGEST);
        Md4State state = Md4State.fromDigestBytes(digest);

        digest[0] = 0;

        assertArrayEquals(HexFormat.of().parseHex(ABC_DIGEST), state.toDigestBytes());
    }

    @Test
    void testOutputIndependence() {
        Md4State state = Md4State.fromDigestBytes(HexFormat.of().parseHex(ABC_DIGEST));
        byte[] digest = state.toDigestBytes();

        digest[0] = 0;

        assertArrayEquals(HexFormat.of().parseHex(ABC_DIGEST), state.toDigestBytes());
    }
}
