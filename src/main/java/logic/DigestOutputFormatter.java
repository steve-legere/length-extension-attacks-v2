package logic;

import java.util.HexFormat;
import java.util.Objects;
import model.DataEncoding;

/**
 * Formats extended digests using the representation conventions of the original digest.
 *
 * <p>Preserves the original encoding, consistent hexadecimal capitalization, and Base64 padding
 * conventions.
 *
 * <p>Mixed-case and numeric-only hexadecimal representations default to lowercase. URL percent
 * encoding uses the standard BinaryCodec representation.
 */
public final class DigestOutputFormatter {

    private DigestOutputFormatter() {}

    /**
     * Encodes an extended digest using the representation conventions of a previously validated
     * original digest.
     *
     * <p>The supplied encoding must correspond to the encoding actually used to decode the original
     * digest.
     *
     * @param encoding the original digest encoding
     * @param originalRepresentation the original textual digest
     * @param extendedDigest the extended digest bytes
     * @return the formatted extended digest
     * @throws NullPointerException if any parameter is null
     * @throws IllegalArgumentException if the encoding is unsupported
     */
    public static String encodeMatching(
            DataEncoding encoding, String originalRepresentation, byte[] extendedDigest) {

        Objects.requireNonNull(encoding, "Encoding cannot be null");
        Objects.requireNonNull(originalRepresentation, "Original representation cannot be null");
        Objects.requireNonNull(extendedDigest, "Extended digest cannot be null");

        String normalized = originalRepresentation.strip();

        return switch (encoding) {
            case HEX -> encodeMatchingHex(normalized, extendedDigest);

            case BASE64, BASE64_URL ->
                    BinaryCodec.encodeBase64(encoding, extendedDigest, normalized.endsWith("="));

            case URL_PERCENT -> BinaryCodec.encode(DataEncoding.URL_PERCENT, extendedDigest);

            case UTF8 ->
                    throw new IllegalArgumentException("Unsupported digest encoding: " + encoding);
        };
    }

    /**
     * Encodes a hexadecimal digest using the capitalization convention of the original
     * representation.
     *
     * <p>Uppercase output is used only when the original contains uppercase hexadecimal letters and
     * no lowercase hexadecimal letters.
     *
     * @param originalRepresentation the original hexadecimal digest
     * @param extendedDigest the extended digest bytes
     * @return the formatted hexadecimal digest
     */
    private static String encodeMatchingHex(String originalRepresentation, byte[] extendedDigest) {

        boolean hasUppercase = originalRepresentation.chars().anyMatch(c -> c >= 'A' && c <= 'F');

        boolean hasLowercase = originalRepresentation.chars().anyMatch(c -> c >= 'a' && c <= 'f');

        if (hasUppercase && !hasLowercase) {
            return HexFormat.of().withUpperCase().formatHex(extendedDigest);
        }

        return BinaryCodec.encode(DataEncoding.HEX, extendedDigest);
    }
}
