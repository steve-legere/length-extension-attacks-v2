package crypto;

public class Md5StateTest {

    public static void main(String[] args) {

        String digest = "900150983cd24fb0d6963f7d28e17f72";

        Md5State state = Md5State.fromDigest(digest);

        // Test state extraction
        Md5State expected = new Md5State(
                0x98500190,
                0xb04fd23c,
                0x7d3f96d6,
                0x727fe128
        );

        if (!state.equals(expected)) {
            throw new AssertionError("MD5 state mismatch");
        }

        // Test digest serialization
        if (!digest.equals(state.toDigest())) {
            throw new AssertionError("Digest serialization mismatch");
        }

        // Test initial state
        Md5State initial = Md5State.initial();

        String initialHex = "0123456789abcdeffedcba9876543210";

        if (!initialHex.equals(initial.toDigest())) {
            throw new AssertionError("Initial state mismatch");
        }

        // Test initial state serialization and deserialization
        if (!initial.equals(Md5State.fromDigest(initialHex))) {
            throw new AssertionError("Initial state round trip failed");
        }

        System.out.println("Extracted state: " + state.toDigest());
        System.out.println("Initial state:   " + initial.toDigest());
        System.out.println("All tests passed");
    }
}