package crypto;

import java.util.Arrays;
import java.util.Objects;
import model.LengthExtensionRequest;
import model.LengthExtensionResult;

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
     * @param gluePadding the reconstructed MD5 glue padding
     * @param appendData the additional bytes to append
     * @return a newly allocated byte array containing the extended message
     * @throws NullPointerException if any input array is null
     * @throws ArithmeticException if the combined length exceeds the representable range of a Java
     *     int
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

    /**
     * Continues MD5 hashing from an existing chaining state.
     *
     * <p>The processed length must include all previously compressed bytes, including any original
     * glue padding, and must be aligned to the MD5 block size of 64 bytes.
     *
     * <p>Final padding is calculated using the combined length of the previously processed bytes
     * and the additional data, as required by RFC 1321.
     *
     * <p>Neither the supplied state nor the additional data is modified.
     *
     * @param state the existing MD5 chaining state
     * @param processedLength the number of bytes previously processed
     * @param appendData the additional bytes to process
     * @return the final MD5 chaining state after processing the additional data and final padding
     * @throws NullPointerException if the state or append data is null
     * @throws IllegalArgumentException if the processed length is negative or not aligned to the
     *     MD5 block size
     * @throws ArithmeticException if a message length or array size calculation overflows
     * @see <a href="https://www.rfc-editor.org/rfc/rfc1321">RFC 1321</a>
     */
    static Md5State continueHash(Md5State state, long processedLength, byte[] appendData) {

        Objects.requireNonNull(state, "MD5 state cannot be null");
        Objects.requireNonNull(appendData, "Append data cannot be null");

        if (processedLength < 0 || processedLength % 64 != 0) {
            throw new IllegalArgumentException(
                    "Processed length must be a non-negative multiple of 64");
        }

        // CHECKED ARITHMETIC: Prevent overflow when calculating
        // the total message length before final padding.
        long messageLength = Math.addExact(processedLength, appendData.length);

        byte[] padding = Md5Padding.generate(messageLength);

        // CHECKED ARITHMETIC: Prevent overflow when calculating
        // the allocation size of the remaining message blocks.
        int remainingLength = Math.addExact(appendData.length, padding.length);

        byte[] remainingData = Arrays.copyOf(appendData, remainingLength);

        System.arraycopy(padding, 0, remainingData, appendData.length, padding.length);

        // Continue compression from the supplied chaining state.
        Md5State currentState = state;

        for (int offset = 0; offset < remainingData.length; offset += 64) {
            byte[] block = Arrays.copyOfRange(remainingData, offset, offset + 64);

            currentState = Md5Compression.compress(currentState, block);
        }

        return currentState;
    }

    /**
     * Performs an MD5 hash length extension operation using the supplied request.
     *
     * <p>Reconstructs the original chaining state and glue padding using the known digest, original
     * message length, and assumed secret prefix length. Continues hashing from the reconstructed
     * state to calculate the extended digest.
     *
     * <p>The resulting extended message contains the original message, reconstructed glue padding,
     * and appended data, excluding the secret prefix.
     *
     * <p>The cryptographic validity of the result depends on the supplied digest and assumed secret
     * length being correct. This method cannot independently verify either against the unknown
     * secret.
     *
     * @param request the parameters required to perform the length extension
     * @return the extended message and its calculated digest as raw bytes
     * @throws NullPointerException if the request is null
     * @throws IllegalArgumentException if the original digest is not exactly 16 bytes
     * @throws ArithmeticException if a message length or array size calculation overflows
     */
    public static LengthExtensionResult extend(LengthExtensionRequest request) {
        Objects.requireNonNull(request, "Request cannot be null");

        // Extract request components.
        byte[] originalMessage = request.originalMessage();
        byte[] appendData = request.appendData();
        long secretLength = request.secretLength();

        // Reconstruct the original MD5 chaining state.
        Md5State originalState = Md5State.fromDigestBytes(request.originalDigestBytes());

        // Reconstruct the original glue padding.
        byte[] gluePadding = gluePadding(secretLength, originalMessage.length);

        // CHECKED ARITHMETIC: Calculate the total number of bytes
        // previously processed, including the secret and glue padding.
        long originalLength = Math.addExact(secretLength, originalMessage.length);
        long processedLength = Math.addExact(originalLength, gluePadding.length);

        // Construct the extended message, excluding the secret prefix.
        byte[] extendedMessage = buildExtendedMessage(originalMessage, gluePadding, appendData);

        // Resume hashing from the original chaining state.
        Md5State extendedState = continueHash(originalState, processedLength, appendData);

        return LengthExtensionResult.fromDigestBytes(
                extendedMessage, extendedState.toDigestBytes());
    }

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
