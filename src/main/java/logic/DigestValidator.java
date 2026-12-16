package logic;

import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import model.HashAlgorithm;

/**
 * Provides algorithm-specific validation and candidate identification for decoded binary digests.
 *
 * <p>Validation determines whether a digest has the expected byte length for a selected algorithm.
 * It does not establish the digest's cryptographic authenticity or identify its originating
 * algorithm.
 */
public final class DigestValidator {

    /** Represents the outcome of binary digest validation. */
    public enum Status {

        /** No digest was supplied. */
        EMPTY,

        /** The digest length does not match the selected algorithm. */
        INCORRECT_LENGTH,

        /** The digest has the expected byte length. */
        VALID
    }

    /** Prevents instantiation of this stateless utility class. */
    private DigestValidator() {}

    /**
     * Identifies supported hashing algorithms whose digest lengths match the supplied binary
     * digest.
     *
     * <p>Multiple algorithms may produce digests of the same length. A matching length does not
     * establish which algorithm produced the supplied digest.
     *
     * <p>An empty list is returned if no supported algorithm matches the digest length.
     *
     * @param digest the decoded digest bytes
     * @return an unmodifiable list of compatible supported algorithms
     * @throws NullPointerException if the digest is null
     */
    public static List<HashAlgorithm> findCandidatesBytes(byte[] digest) {
        Objects.requireNonNull(digest, "Digest cannot be null");

        return Arrays.stream(HashAlgorithm.values())
                .filter(algorithm -> algorithm.digestLengthBytes() == digest.length)
                .toList();
    }

    /**
     * Validates the length of a decoded binary digest against the selected hashing algorithm.
     *
     * <p>All byte values are permitted. Textual encoding validation must be performed before
     * invoking this method.
     *
     * <p>This method validates digest length only and does not establish the cryptographic
     * authenticity or origin of the supplied digest.
     *
     * @param algorithm the hashing algorithm against which to validate
     * @param digest the decoded digest bytes
     * @return the digest validation status
     * @throws NullPointerException if the algorithm or digest is null
     */
    public static Status validateBytes(HashAlgorithm algorithm, byte[] digest) {
        Objects.requireNonNull(algorithm, "Algorithm cannot be null");
        Objects.requireNonNull(digest, "Digest cannot be null");

        if (digest.length == 0) {
            return Status.EMPTY;
        }

        if (digest.length != algorithm.digestLengthBytes()) {
            return Status.INCORRECT_LENGTH;
        }

        return Status.VALID;
    }
}
