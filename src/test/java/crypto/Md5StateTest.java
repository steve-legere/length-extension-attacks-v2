package crypto;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class Md5StateTest {

    private static final String DIGEST =
            "900150983cd24fb0d6963f7d28e17f72";

    private static final Md5State EXPECTED_STATE = new Md5State(
            0x98500190,
            0xb04fd23c,
            0x7d3f96d6,
            0x727fe128
    );

    @Test
    void testStateExtraction() {
        assertEquals(EXPECTED_STATE, Md5State.fromDigest(DIGEST));
    }

    @Test
    void testDigestSerialization() {
        assertEquals(DIGEST, EXPECTED_STATE.toDigest());
    }

    @Test
    void testInitialState() {
        Md5State expected = new Md5State(
                0x67452301,
                0xefcdab89,
                0x98badcfe,
                0x10325476
        );

        assertEquals(expected, Md5State.initial());
    }

    @Test
    void testRoundTrip() {
        assertEquals(
                EXPECTED_STATE,
                Md5State.fromDigest(EXPECTED_STATE.toDigest())
        );

        assertEquals(
                Md5State.initial(),
                Md5State.fromDigest(Md5State.initial().toDigest())
        );
    }

    @Test
    void testInvalidDigestLength() {
        assertThrows(
                IllegalArgumentException.class,
                () -> Md5State.fromDigest("1234")
        );
    }

    @Test
    void testInvalidHexadecimalCharacters() {
        assertThrows(
                IllegalArgumentException.class,
                () -> Md5State.fromDigest(
                        "zz0150983cd24fb0d6963f7d28e17f72"
                )
        );
    }
}