package crypto;

import java.util.Arrays;
import java.util.Objects;
import model.LengthExtensionRequest;
import model.LengthExtensionResult;

/**
 * Performs length extension against SHA-1 secret-prefix hash constructions.
 *
 * <p>Reconstructs the original chaining state from the complete digest and continues hashing after
 * the original glue padding, without requiring the secret bytes.
 */
public final class Sha1LengthExtension {

    private Sha1LengthExtension() {}

    /**
     * Concatenates the original message, glue padding and appended bytes.
     *
     * @param originalMessage the known message without the secret prefix
     * @param gluePadding the original SHA-1 padding
     * @param appendData the additional bytes
     * @return a newly allocated extended message without the secret prefix
     * @throws NullPointerException if any input is null
     * @throws ArithmeticException if the total array size overflows
     */
    static byte[] buildExtendedMessage(
            byte[] originalMessage, byte[] gluePadding, byte[] appendData) {
        Objects.requireNonNull(originalMessage, "Original message cannot be null");
        Objects.requireNonNull(gluePadding, "Glue padding cannot be null");
        Objects.requireNonNull(appendData, "Append data cannot be null");

        // CHECKED ARITHMETIC: Array sizes and offsets must not silently overflow.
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
     * Continues SHA-1 hashing from an existing chaining state.
     *
     * <p>The processed length includes all previously compressed bytes, including any glue padding.
     * The new final padding is calculated using the complete extended message length, including the
     * unknown secret prefix.
     *
     * @param state the existing SHA-1 chaining state
     * @param processedLength the number of previously compressed bytes
     * @param appendData the additional bytes to process
     * @return the final SHA-1 chaining state
     * @throws NullPointerException if the state or appended data is null
     * @throws IllegalArgumentException if the processed length is negative or unaligned, or the
     *     extended message length exceeds the SHA-1 limit
     * @throws ArithmeticException if a message length or array size calculation overflows
     */
    static Sha1State continueHash(Sha1State state, long processedLength, byte[] appendData) {
        Objects.requireNonNull(state, "SHA-1 state cannot be null");
        Objects.requireNonNull(appendData, "Append data cannot be null");

        if (processedLength < 0 || processedLength % 64 != 0) {
            throw new IllegalArgumentException(
                    "Processed length must be a non-negative multiple of 64");
        }

        // CHECKED ARITHMETIC: Application-level message lengths must not overflow.
        long messageLength = Math.addExact(processedLength, appendData.length);

        // Sha1Padding also enforces the unsigned 64-bit bit-length limit.
        byte[] padding = Sha1Padding.generate(messageLength);

        // CHECKED ARITHMETIC: Prevent overflow in the temporary block buffer size.
        int remainingLength = Math.addExact(appendData.length, padding.length);
        byte[] remainingData = Arrays.copyOf(appendData, remainingLength);
        System.arraycopy(padding, 0, remainingData, appendData.length, padding.length);

        Sha1State currentState = state;

        for (int offset = 0; offset < remainingData.length; offset += 64) {
            byte[] block = Arrays.copyOfRange(remainingData, offset, offset + 64);
            currentState = Sha1Compression.compress(currentState, block);
        }

        return currentState;
    }

    /**
     * Performs a complete SHA-1 length extension operation.
     *
     * <p>The result includes the glue padding, but excludes the unknown secret and the final
     * padding used internally by SHA-1. Its validity depends on the supplied original digest and
     * secret-length assumption.
     *
     * @param request the operation parameters
     * @return the extended message and binary digest
     * @throws NullPointerException if the request is null
     * @throws IllegalArgumentException if the digest length is not 20 bytes or either message
     *     length exceeds the SHA-1 limit
     * @throws ArithmeticException if a message length or array size calculation overflows
     */
    public static LengthExtensionResult extend(LengthExtensionRequest request) {
        Objects.requireNonNull(request, "Request cannot be null");

        byte[] originalMessage = request.originalMessage();
        byte[] appendData = request.appendData();
        long secretLength = request.secretLength();

        Sha1State originalState = Sha1State.fromDigestBytes(request.originalDigestBytes());

        // CHECKED ARITHMETIC: Include the unknown secret in both length calculations.
        long originalLength = Math.addExact(secretLength, originalMessage.length);
        byte[] gluePadding = Sha1Padding.generate(originalLength);
        long processedLength = Math.addExact(originalLength, gluePadding.length);

        Sha1State extendedState = continueHash(originalState, processedLength, appendData);
        byte[] extendedMessage = buildExtendedMessage(originalMessage, gluePadding, appendData);

        return LengthExtensionResult.fromDigestBytes(
                extendedMessage, extendedState.toDigestBytes());
    }
}
