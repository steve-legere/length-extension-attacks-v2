package logic;

import java.util.HexFormat;
import java.util.Objects;
import model.HashAlgorithm;

/**
 * Provides syntactic validation of hexadecimal hash digests.
 *
 * <p>Validation determines whether a digest has the expected hexadecimal representation and length
 * for a selected algorithm. It does not establish the digest's cryptographic authenticity or
 * identify the algorithm that originally produced it.
 */
public final class DigestValidator {

    /** Represents the outcome of a digest validation operation. */
    public enum Status {

        /** No digest was supplied. */
        EMPTY,

        /** The digest contains non-hexadecimal characters. */
        INVALID_CHARACTERS,

        /** The digest length does not match the selected algorithm. */
        INCORRECT_LENGTH,

        /** The digest is syntactically valid. */
        VALID
    }

    /** Prevents instantiation of this stateless utility class. */
    private DigestValidator() {}

    /**
     * Validates a hexadecimal digest against the selected algorithm.
     *
     * <p>Leading and trailing whitespace is ignored. Internal whitespace and non-ASCII hexadecimal
     * characters are rejected.
     *
     * @param algorithm the expected hashing algorithm
     * @param digest the hexadecimal digest to validate
     * @return the validation status
     * @throws NullPointerException if either parameter is null
     */
    public static Status validate(HashAlgorithm algorithm, String digest) {

        Objects.requireNonNull(algorithm, "Hash algorithm cannot be null");
        Objects.requireNonNull(digest, "Digest cannot be null");

        String normalized = digest.strip();

        if (normalized.isEmpty()) {
            return Status.EMPTY;
        }

        if (!isHexadecimal(normalized)) {
            return Status.INVALID_CHARACTERS;
        }

        if (normalized.length() != algorithm.digestLengthHex()) {
            return Status.INCORRECT_LENGTH;
        }

        return Status.VALID;
    }

    /**
     * Determines whether a non-empty string consists exclusively of ASCII hexadecimal characters.
     *
     * <p>No whitespace normalization is performed.
     *
     * @param text the string to examine
     * @return true if the string contains only ASCII hexadecimal characters and is not empty
     * @throws NullPointerException if the text is null
     */
    public static boolean isHexadecimal(String text) {
        Objects.requireNonNull(text, "Text cannot be null");

        if (text.isEmpty()) {
            return false;
        }

        for (int i = 0; i < text.length(); i++) {
            if (!HexFormat.isHexDigit(text.charAt(i))) {
                return false;
            }
        }

        return true;
    }
}
