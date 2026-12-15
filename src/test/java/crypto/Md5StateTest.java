package crypto;

import static org.junit.jupiter.api.Assertions.*;
import static util.Bytes.bytes;

import java.util.HexFormat;
import org.junit.jupiter.api.Test;

class Md5StateTest {

    private static final String DIGEST = "900150983cd24fb0d6963f7d28e17f72";

    private static final Md5State EXPECTED_STATE =
            new Md5State(0x98500190, 0xb04fd23c, 0x7d3f96d6, 0x727fe128);

    @Test
    void testInitialState() {
        Md5State expected = new Md5State(0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476);

        assertEquals(expected, Md5State.initial());
    }

    @Test
    void testFromDigestBytes() {
        byte[] digest = HexFormat.of().parseHex(DIGEST);

        assertEquals(EXPECTED_STATE, Md5State.fromDigestBytes(digest));
    }

    @Test
    void testToDigestBytes() {
        byte[] expected = HexFormat.of().parseHex(DIGEST);

        assertArrayEquals(expected, EXPECTED_STATE.toDigestBytes());
    }

    @Test
    void testRoundTrip() {
        assertEquals(EXPECTED_STATE, Md5State.fromDigestBytes(EXPECTED_STATE.toDigestBytes()));

        assertEquals(
                Md5State.initial(), Md5State.fromDigestBytes(Md5State.initial().toDigestBytes()));
    }

    @Test
    void testInvalidBinaryDigestLengths() {
        assertThrows(IllegalArgumentException.class, () -> Md5State.fromDigestBytes(bytes()));

        assertThrows(
                IllegalArgumentException.class, () -> Md5State.fromDigestBytes(bytes(0x12, 0x34)));

        assertThrows(IllegalArgumentException.class, () -> Md5State.fromDigestBytes(new byte[15]));

        assertThrows(IllegalArgumentException.class, () -> Md5State.fromDigestBytes(new byte[17]));
    }

    @Test
    void testNullBinaryDigest() {
        assertThrows(NullPointerException.class, () -> Md5State.fromDigestBytes(null));
    }

    @Test
    void testBinaryDigestInputIndependence() {
        byte[] digest = HexFormat.of().parseHex(DIGEST);
        byte[] expected = digest.clone();

        Md5State state = Md5State.fromDigestBytes(digest);

        digest[0] = 0x00;

        assertArrayEquals(expected, state.toDigestBytes());
    }

    @Test
    void testBinaryDigestOutputIndependence() {
        byte[] expected = HexFormat.of().parseHex(DIGEST);

        Md5State state = Md5State.fromDigestBytes(expected);

        byte[] digest = state.toDigestBytes();
        digest[0] = 0x00;

        assertArrayEquals(expected, state.toDigestBytes());
    }
}
