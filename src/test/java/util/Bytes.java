package util;

/**
 * Provides utility methods for constructing binary test data using
 * unsigned byte values.
 */
public final class Bytes {

    /**
     * Prevents instantiation of this utility class.
     */
    private Bytes() {
    }

    /**
     * Constructs a byte array from unsigned 8-bit integer values.
     *
     * <p>Each input value must be between 0x00 and 0xFF, inclusive.
     * The underlying 8-bit representation is preserved regardless
     * of Java's signed byte representation.
     *
     * @param values the unsigned byte values
     * @return a newly allocated byte array containing the supplied values
     * @throws IllegalArgumentException if any value is outside the valid range
     * @throws NullPointerException     if values is null
     */
    public static byte[] bytes(int... values) {
        byte[] result = new byte[values.length];

        for (int i = 0; i < values.length; i++) {
            if (values[i] < 0x00 || values[i] > 0xff) {
                throw new IllegalArgumentException(
                        "Byte value must be between 0x00 and 0xff");
            }

            // INTENTIONAL NARROWING: Preserve the validated 8-bit
            // representation regardless of Java's byte signedness.
            // Java is stupid, this shouldn't be necessary.
            result[i] = (byte) values[i];
        }

        return result;
    }
}