package crypto;

import java.util.Objects;

/**
 * Provides MD5-specific operations for performing hash length extensions.
 *
 * <p>Uses the existing MD5 padding, state, and compression primitives to support length extension
 * operations without requiring knowledge of the original secret prefix.
 */
public final class Md5LengthExtension {

    /**
     * Prevents instantiation of this stateless utility class.
     */
    private Md5LengthExtension() {
    }

    /**
     * Reconstructs the original MD5 glue padding using the assumed secret prefix length and the
     * known message length.
     *
     * <p>The padding is calculated from the combined length of the secret prefix and original
     * message. Neither the contents of the secret nor the contents of the original message are
     * required.
     *
     * @param secretLength          the assumed secret prefix length in bytes
     * @param originalMessageLength the known message length in bytes, excluding the secret prefix
     * @return the reconstructed MD5 glue padding
     * @throws IllegalArgumentException if either length is negative
     * @throws ArithmeticException      if the combined length exceeds the representable range of a Java
     *                                  long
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

    /**
     * Constructs an extended message by concatenating the original message, reconstructed glue
     * padding, and additional data.
     *
     * <p>The resulting message excludes the unknown secret prefix. All input bytes are preserved
     * without character encoding or other transformations.
     *
     * <p>Neither the original message, glue padding, nor appended data is modified during this
     * operation.
     *
     * @param originalMessage the known original message bytes
     * @param gluePadding     the reconstructed MD5 glue padding
     * @param appendData      the additional bytes to append
     * @return a newly allocated byte array containing the extended message
     * @throws NullPointerException if any input array is null
     * @throws ArithmeticException  if the combined length exceeds the representable range of a Java
     *                              int
     */
    static byte[] buildExtendedMessage(
            byte[] originalMessage, byte[] gluePadding, byte[] appendData) {

        Objects.requireNonNull(originalMessage, "Original message cannot be null");
        Objects.requireNonNull(gluePadding, "Glue padding cannot be null");
        Objects.requireNonNull(appendData, "Append data cannot be null");

        // CHECKED ARITHMETIC: Prevent overflow when calculating
        // array offsets and the total allocation size.
        int appendOffset = Math.addExact(originalMessage.length, gluePadding.length);

        int totalLength = Math.addExact(appendOffset, appendData.length);

        byte[] extendedMessage = new byte[totalLength];

        System.arraycopy(originalMessage, 0, extendedMessage, 0, originalMessage.length);

        System.arraycopy(
                gluePadding, 0, extendedMessage, originalMessage.length, gluePadding.length);

        System.arraycopy(appendData, 0, extendedMessage, appendOffset, appendData.length);

        return extendedMessage;
    }
}
