package logic;

import java.util.HexFormat;
import java.util.Objects;
import java.util.regex.Pattern;
import model.DataEncoding;

/**
 * Detects the likely textual encoding of a digest using deterministic precedence rules.
 *
 * <p>Detection is heuristic and does not guarantee that the input is valid under the detected
 * encoding.
 *
 * <p>This class does not perform decoding, algorithm identification, digest length validation, or
 * fallback detection.
 */
public final class DigestEncodingDetector {

    private static final Pattern PERCENT_ESCAPE = Pattern.compile("%[0-9a-fA-F]{2}");

    private DigestEncodingDetector() {}

    /**
     * Determines the likely encoding of a textual digest.
     *
     * <p>Detection precedence is URL percent encoding, hexadecimal, URL-safe Base64, and standard
     * Base64.
     *
     * <p>The input is expected to have already undergone any caller-specific whitespace
     * normalization.
     *
     * @param text the textual digest to examine
     * @return the detected encoding
     * @throws NullPointerException if the input is null
     * @throws IllegalArgumentException if the input is empty or blank
     */
    public static DataEncoding detect(String text) {
        Objects.requireNonNull(text, "Digest cannot be null");

        if (text.isBlank()) {
            throw new IllegalArgumentException("Digest cannot be empty");
        }

        if (PERCENT_ESCAPE.matcher(text).find()) {
            return DataEncoding.URL_PERCENT;
        }

        if (isHexadecimal(text)) {
            return DataEncoding.HEX;
        }

        if (text.indexOf('-') >= 0 || text.indexOf('_') >= 0) {
            return DataEncoding.BASE64_URL;
        }

        return DataEncoding.BASE64;
    }

    /**
     * Determines whether the input consists exclusively of ASCII hexadecimal characters.
     *
     * @param text the input to examine
     * @return true if the input is non-empty and entirely hexadecimal
     */
    private static boolean isHexadecimal(String text) {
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
