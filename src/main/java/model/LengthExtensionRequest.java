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
 * <p>Algorithm-specific validation, including digest length and hexadecimal format, is delegated to
 * the cryptographic implementation.
 *
 * <p>The automatically generated equality and hash code methods use reference-based equality for
 * array components rather than comparing their contents.
 *
 * @param originalMessage the known original message bytes, excluding the unknown secret prefix
 * @param originalDigest the known hexadecimal digest of the original message, including the secret
 *     prefix in the hash computation
 * @param secretLength the assumed length of the secret prefix in bytes
 * @param appendData the additional bytes to append to the original message
 */
public record LengthExtensionRequest(
        byte[] originalMessage, String originalDigest, long secretLength, byte[] appendData) {

    /**
     * Creates a length extension request and validates its input parameters.
     *
     * <p>Empty byte arrays and a zero-length secret are permitted. Mutable input arrays are
     * defensively copied before being stored.
     *
     * @param originalMessage the known original message bytes
     * @param originalDigest the known hexadecimal digest
     * @param secretLength the assumed secret prefix length in bytes
     * @param appendData the additional bytes to append
     * @throws NullPointerException if any reference parameter is null
     * @throws IllegalArgumentException if the secret length is negative
     */
    public LengthExtensionRequest {
        Objects.requireNonNull(originalMessage, "Original message cannot be null");
        Objects.requireNonNull(originalDigest, "Original digest cannot be null");
        Objects.requireNonNull(appendData, "Append data cannot be null");

        if (secretLength < 0) {
            throw new IllegalArgumentException("Secret length cannot be negative");
        }

        // Defensive copies prevent callers from modifying internal data
        // through references to the original input arrays.
        originalMessage = originalMessage.clone();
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
}
