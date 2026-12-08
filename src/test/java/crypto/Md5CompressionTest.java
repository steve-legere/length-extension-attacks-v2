package crypto;

public class Md5CompressionTest {

    public static void main(String[] args) {

        int x = 0x12345678;
        int y = 0xabcdef01;
        int z = 0x0f0f0f0f;

        check("F", 0x0f0f4f07, Md5Compression.f(x, y, z));
        check("G", 0xa2c4e608, Md5Compression.g(x, y, z));
        check("H", 0xb6f6b676, Md5Compression.h(x, y, z));
        check("I", 0x593919f9, Md5Compression.i(x, y, z));

        System.out.println("All tests passed");
    }

    private static void check(String name, int expected, int actual) {

        if (expected != actual) {
            throw new AssertionError(String.format(
                    "%s: expected %08x, got %08x",
                    name, expected, actual
            ));
        }

        System.out.printf("%s: %08x (PASS)%n", name, actual);
    }
}