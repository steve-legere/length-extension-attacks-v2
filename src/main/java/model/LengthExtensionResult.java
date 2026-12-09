package model;

import java.util.Objects;

/**
 * Represents the output of a hash length extension operation.
 *
 * <p>Contains the extended message and its corresponding hexadecimal digest, independently of the
 * hashing algorithm used to produce them.
 *
 * <p>The extended message consists of the original known message, reconstructed glue padding, and
 * appended data. It does not contain the unknown secret prefix.
 *
 * <p>The message byte array is defensively copied during construction and access to prevent
 * external modification of the result.
 *
 * <p>The automatically generated equality and hash code methods use reference-based equality for
 * the array component rather than comparing its contents.
 *
 * @param extendedMessage the extended message bytes, excluding the unknown secret prefix
 * @param extendedDigest the hexadecimal digest corresponding to the extended message under the
 *     assumed secret prefix
 */
public record LengthExtensionResult(byte[] extendedMessage, String extendedDigest) {

    /**
     * Creates a length extension result and validates its components.
     *
     * <p>The extended message is defensively copied before being stored. This constructor does not
     * independently verify the cryptographic validity of the supplied message or digest.
     *
     * @param extendedMessage the extended message bytes
     * @param extendedDigest the calculated hexadecimal digest
     * @throws NullPointerException if either parameter is null
     */
    public LengthExtensionResult {
        Objects.requireNonNull(extendedMessage, "Extended message cannot be null");
        Objects.requireNonNull(extendedDigest, "Extended digest cannot be null");

        // Prevent modification through the original array reference.
        extendedMessage = extendedMessage.clone();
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
}
