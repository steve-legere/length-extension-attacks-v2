package crypto;

/**
 * Provides MD5-specific operations for performing hash length extensions.
 *
 * <p>Uses the existing MD5 padding, state, and compression primitives to support length extension
 * operations without requiring knowledge of the original secret prefix.
 */
public final class Md5LengthExtension {

    /** Prevents instantiation of this stateless utility class. */
    private Md5LengthExtension() {}

    /**
     * Reconstructs the original MD5 glue padding using the assumed secret prefix length and the
     * known message length.
     *
     * <p>The padding is calculated from the combined length of the secret prefix and original
     * message. Neither the contents of the secret nor the contents of the original message are
     * required.
     *
     * @param secretLength the assumed secret prefix length in bytes
     * @param originalMessageLength the known message length in bytes, excluding the secret prefix
     * @return the reconstructed MD5 glue padding
     * @throws IllegalArgumentException if either length is negative
     * @throws ArithmeticException if the combined length exceeds the representable range of a Java
     *     long
     */
    static byte[] gluePadding(long secretLength, int originalMessageLength) {

        if (secretLength < 0 || originalMessageLength < 0) {
            throw new IllegalArgumentException("Lengths cannot be negative");
        }

        // CHECKED ARITHMETIC: Unlike MD5's internal modular arithmetic,
        // application-level message lengths must not silently overflow.
        long totalLength = Math.addExact(secretLength, originalMessageLength);

        return Md5Padding.generate(totalLength);
    }
}
