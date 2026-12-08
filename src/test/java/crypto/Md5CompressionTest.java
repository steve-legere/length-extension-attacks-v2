package crypto;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

class Md5CompressionTest {

    private static final int X = 0x12345678;
    private static final int Y = 0xabcdef01;
    private static final int Z = 0x0f0f0f0f;

    @Test
    void testF() {
        assertEquals(0x0f0f4f07, Md5Compression.f(X, Y, Z));
    }

    @Test
    void testG() {
        assertEquals(0xa2c4e608, Md5Compression.g(X, Y, Z));
    }

    @Test
    void testH() {
        assertEquals(0xb6f6b676, Md5Compression.h(X, Y, Z));
    }

    @Test
    void testI() {
        assertEquals(0x593919f9, Md5Compression.i(X, Y, Z));
    }
}
