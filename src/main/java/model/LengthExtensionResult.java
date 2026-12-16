package model;

import java.util.Objects;

/**
 * Represents the output of a hash length extension operation.
 *
 * <p>Contains the extended message and its corresponding binary digest, independently of the
 * hashing algorithm used to produce them.
 *
 * <p>The extended message consists of the original known message, reconstructed glue padding, and
 * appended data. It does not contain the unknown secret prefix.
 *
 * <p>Byte arrays are defensively copied during construction and access to prevent external
 * modification of the result.
 *
 * <p>Textual encoding and decoding are handled outside this model.
 *
 * <p>The automatically generated equality and hash code methods use reference-based equality for
 * array components rather than comparing their contents.
 *
 * @param extendedMessage the extended message bytes, excluding the unknown secret prefix
 * @param extendedDigestBytes the raw digest bytes corresponding to the extended message under the
 *     assumed secret prefix
 */
public record LengthExtensionResult(byte[] extendedMessage, byte[] extendedDigestBytes) {

    /**
     * Creates a length extension result and validates its components.
     *
     * <p>Mutable input arrays are defensively copied before being stored. This constructor does not
     * independently verify the cryptographic validity of the supplied message or digest.
     *
     * @param extendedMessage the extended message bytes
     * @param extendedDigestBytes the calculated digest as raw bytes
     * @throws NullPointerException if either array is null
     */
    public LengthExtensionResult {
        Objects.requireNonNull(extendedMessage, "Extended message cannot be null");
        Objects.requireNonNull(extendedDigestBytes, "Extended digest cannot be null");

        // Defensive copies prevent callers from modifying internal data
        // through references to the original input arrays.
        extendedMessage = extendedMessage.clone();
        extendedDigestBytes = extendedDigestBytes.clone();
    }

    /**
     * Returns a defensive copy of the extended digest.
     *
     * <p>Modifying the returned array does not affect this result.
     *
     * @return a copy of the extended digest bytes
     */
    @Override
    public byte[] extendedDigestBytes() {
        return extendedDigestBytes.clone();
    }

    /**
     * Returns a defensive copy of the extended message.
     *
     * <p>Modifying the returned array does not affect this result.
     *
     * @return a copy of the extended message bytes
     */
    @Override
    public byte[] extendedMessage() {
        return extendedMessage.clone();
    }

    /**
     * Constructs a length extension result using a binary digest.
     *
     * <p>No algorithm-specific digest length validation is performed.
     *
     * @param extendedMessage the extended message, excluding the secret
     * @param extendedDigest the calculated digest as raw bytes
     * @return the constructed length extension result
     * @throws NullPointerException if either array is null
     */
    public static LengthExtensionResult fromDigestBytes(
            byte[] extendedMessage, byte[] extendedDigest) {

        return new LengthExtensionResult(extendedMessage, extendedDigest);
    }
}
