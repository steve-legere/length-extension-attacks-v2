package crypto;

public final class Md5Compression {

    private Md5Compression() {}

    //
    static int f(int x, int y, int z) {
        return (x & y) | (~x & z);
    }

    static int g(int x, int y, int z) {
        return (x & z) | (y & ~z);
    }

    static int h(int x, int y, int z) {
        return x ^ y ^ z;
    }

    static int i(int x, int y, int z) {
        return y ^ (x | ~z);
    }
}
