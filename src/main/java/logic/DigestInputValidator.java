package logic;

import java.util.List;
import java.util.Objects;
import java.util.Optional;
import model.DataEncoding;
import model.HashAlgorithm;

/**
 * Coordinates digest encoding detection, decoding, and binary validation.
 *
 * <p>Automatic detection operates on a single encoding layer. Alternative encodings are not
 * attempted when decoding or length validation fails.
 */
public final class DigestInputValidator {

    /** Represents the outcome of digest input validation. */
    public enum Status {
        EMPTY,
        UNRECOGNIZED_ENCODING,
        INVALID_REPRESENTATION,
        INCORRECT_LENGTH,
        VALID
    }

    /**
     * Contains the outcome of digest input validation.
     *
     * <p>Decoded bytes and algorithm candidates are retained even when the digest length is
     * incompatible with the selected algorithm.
     *
     * <p>When decoding has not succeeded, the digest byte array and candidate list are empty.
     *
     * @param status the validation outcome
     * @param encoding the identified encoding, if available
     * @param digestBytes the decoded digest bytes
     * @param candidates compatible supported hashing algorithms
     * @param decodingError the decoder error message, if available
     */
    public record Result(
            Status status,
            Optional<DataEncoding> encoding,
            byte[] digestBytes,
            List<HashAlgorithm> candidates,
            Optional<String> decodingError) {

        public Result {
            Objects.requireNonNull(status, "Status cannot be null");
            Objects.requireNonNull(encoding, "Encoding cannot be null");
            Objects.requireNonNull(digestBytes, "Digest cannot be null");
            Objects.requireNonNull(candidates, "Candidates cannot be null");
            Objects.requireNonNull(decodingError, "Decoding error cannot be null");

            digestBytes = digestBytes.clone();
            candidates = List.copyOf(candidates);
        }

        /**
         * Returns a defensive copy of the decoded digest.
         *
         * @return the decoded digest bytes
         */
        @Override
        public byte[] digestBytes() {
            return digestBytes.clone();
        }
    }

    private DigestInputValidator() {}

    /**
     * Automatically detects and validates a textual digest.
     *
     * <p>Leading and trailing whitespace is removed before detection and decoding. Internal
     * whitespace is not removed.
     *
     * @param algorithm the selected hashing algorithm
     * @param text the textual digest
     * @return the validation result
     * @throws NullPointerException if either parameter is null
     */
    public static Result validateAuto(HashAlgorithm algorithm, String text) {
        Objects.requireNonNull(algorithm, "Algorithm cannot be null");
        Objects.requireNonNull(text, "Digest cannot be null");

        String normalized = text.strip();

        if (normalized.isEmpty()) {
            return new Result(
                    Status.EMPTY, Optional.empty(), new byte[0], List.of(), Optional.empty());
        }

        Optional<DataEncoding> detectedEncoding = DigestEncodingDetector.detect(normalized);

        if (detectedEncoding.isEmpty()) {
            return new Result(
                    Status.UNRECOGNIZED_ENCODING,
                    Optional.empty(),
                    new byte[0],
                    List.of(),
                    Optional.empty());
        }

        return validateRepresentation(algorithm, detectedEncoding.orElseThrow(), normalized);
    }

    /**
     * Validates a textual digest using an explicitly selected encoding.
     *
     * <p>Automatic encoding detection is bypassed. Alternative encodings are not attempted if
     * decoding or length validation fails.
     *
     * <p>Leading and trailing whitespace is removed before decoding. Internal whitespace is not
     * removed.
     *
     * @param algorithm the selected hashing algorithm
     * @param encoding the explicitly selected digest encoding
     * @param text the textual digest
     * @return the validation result
     * @throws NullPointerException if any parameter is null
     * @throws IllegalArgumentException if the selected encoding is not supported for digest
     *     validation
     */
    public static Result validateExplicit(
            HashAlgorithm algorithm, DataEncoding encoding, String text) {

        Objects.requireNonNull(algorithm, "Algorithm cannot be null");
        Objects.requireNonNull(encoding, "Encoding cannot be null");
        Objects.requireNonNull(text, "Digest cannot be null");

        switch (encoding) {
            case HEX, BASE64, BASE64_URL, URL_PERCENT -> {
                // Supported digest encodings.
            }

            default ->
                    throw new IllegalArgumentException("Unsupported digest encoding: " + encoding);
        }

        String normalized = text.strip();

        if (normalized.isEmpty()) {
            return new Result(
                    Status.EMPTY, Optional.of(encoding), new byte[0], List.of(), Optional.empty());
        }

        return validateRepresentation(algorithm, encoding, normalized);
    }

    /**
     * Decodes and validates a digest using an identified encoding.
     *
     * @param algorithm the selected hashing algorithm
     * @param encoding the identified encoding
     * @param text the normalized textual digest
     * @return the validation result
     */
    private static Result validateRepresentation(
            HashAlgorithm algorithm, DataEncoding encoding, String text) {

        byte[] digestBytes;

        try {
            digestBytes = BinaryCodec.decode(encoding, text);
        } catch (IllegalArgumentException exception) {
            return new Result(
                    Status.INVALID_REPRESENTATION,
                    Optional.of(encoding),
                    new byte[0],
                    List.of(),
                    Optional.ofNullable(exception.getMessage()));
        }

        DigestValidator.Status binaryStatus = DigestValidator.validateBytes(algorithm, digestBytes);

        List<HashAlgorithm> candidates = DigestValidator.findCandidatesBytes(digestBytes);

        Status status =
                switch (binaryStatus) {
                    case EMPTY -> Status.EMPTY;
                    case INCORRECT_LENGTH -> Status.INCORRECT_LENGTH;
                    case VALID -> Status.VALID;
                    case INVALID_CHARACTERS ->
                            throw new IllegalStateException(
                                    "Unexpected character validation failure for binary data");
                };

        return new Result(status, Optional.of(encoding), digestBytes, candidates, Optional.empty());
    }
}
