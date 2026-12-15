package model;

import java.util.Objects;

/**
 * Represents the input parameters required to perform a hash length extension operation.
 *
 * <p>This model is independent of the underlying hashing algorithm, allowing it to be shared across
 * multiple cryptographic implementations.
 *
 * <p>Byte arrays are defensively copied during construction and access to prevent external
 * modification of the request's internal data.
 *
 * <p>Algorithm-specific validation, including digest length, is delegated to the cryptographic
 * implementation. Textual encoding and decoding are handled outside this model.
 *
 * <p>The automatically generated equality and hash code methods use reference-based equality for
 * array components rather than comparing their contents.
 *
 * @param originalMessage the known original message bytes, excluding the unknown secret prefix
 * @param originalDigestBytes the raw digest bytes resulting from hashing the secret prefix and
 *     original message
 * @param secretLength the assumed length of the secret prefix in bytes
 * @param appendData the additional bytes to append to the original message
 */
public record LengthExtensionRequest(
        byte[] originalMessage, byte[] originalDigestBytes, long secretLength, byte[] appendData) {

    /**
     * Creates a length extension request and validates its input parameters.
     *
     * <p>Empty byte arrays and a zero-length secret are permitted. Mutable input arrays are
     * defensively copied before being stored.
     *
     * @param originalMessage the known original message bytes
     * @param originalDigestBytes the known digest as raw bytes
     * @param secretLength the assumed secret prefix length in bytes
     * @param appendData the additional bytes to append
     * @throws NullPointerException if any array is null
     * @throws IllegalArgumentException if the secret length is negative
     */
    public LengthExtensionRequest {
        Objects.requireNonNull(originalMessage, "Original message cannot be null");
        Objects.requireNonNull(originalDigestBytes, "Original digest cannot be null");
        Objects.requireNonNull(appendData, "Append data cannot be null");

        if (secretLength < 0) {
            throw new IllegalArgumentException("Secret length cannot be negative");
        }

        // Defensive copies prevent callers from modifying internal data
        // through references to the original input arrays.
        originalMessage = originalMessage.clone();
        originalDigestBytes = originalDigestBytes.clone();
        appendData = appendData.clone();
    }

    /**
     * Returns a defensive copy of the original message.
     *
     * <p>Modifying the returned array does not affect this request.
     *
     * @return a copy of the original message bytes
     */
    @Override
    public byte[] originalMessage() {
        return originalMessage.clone();
    }

    /**
     * Returns a defensive copy of the original digest.
     *
     * <p>Modifying the returned array does not affect this request.
     *
     * @return a copy of the original digest bytes
     */
    @Override
    public byte[] originalDigestBytes() {
        return originalDigestBytes.clone();
    }

    /**
     * Returns a defensive copy of the data to be appended.
     *
     * <p>Modifying the returned array does not affect this request.
     *
     * @return a copy of the additional message bytes
     */
    @Override
    public byte[] appendData() {
        return appendData.clone();
    }

    /**
     * Constructs a length extension request using a binary digest.
     *
     * <p>No algorithm-specific digest length validation is performed.
     *
     * @param originalMessage the original message, excluding the secret
     * @param originalDigest the original digest as raw bytes
     * @param secretLength the assumed secret prefix length in bytes
     * @param appendData the additional data to append
     * @return the constructed length extension request
     * @throws NullPointerException if any array is null
     * @throws IllegalArgumentException if the secret length is negative
     */
    public static LengthExtensionRequest fromDigestBytes(
            byte[] originalMessage, byte[] originalDigest, long secretLength, byte[] appendData) {

        return new LengthExtensionRequest(
                originalMessage, originalDigest, secretLength, appendData);
    }
}
