package logic;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Objects;
import model.DataEncoding;

/**
 * Converts between raw binary data and supported textual representations.
 *
 * <p>All conversions are independent of the underlying hashing algorithm. Input is not implicitly
 * trimmed, normalized, or otherwise modified.
 *
 * <p>Invalid representations are rejected rather than silently replacing or discarding data.
 */
public final class BinaryCodec {

    /** Prevents instantiation of this stateless utility class. */
    private BinaryCodec() {}

    /**
     * Converts a textual representation into its underlying bytes.
     *
     * @param encoding the encoding of the supplied text
     * @param text the textual representation to decode
     * @return a newly allocated byte array containing the decoded data
     * @throws NullPointerException if either parameter is null
     * @throws IllegalArgumentException if the text is invalid for the selected encoding
     */
    public static byte[] decode(DataEncoding encoding, String text) {
        Objects.requireNonNull(encoding, "Encoding cannot be null");
        Objects.requireNonNull(text, "Text cannot be null");

        return switch (encoding) {
            case UTF8 -> decodeUtf8(text);
            case HEX -> decodeHex(text);
            case BASE64, BASE64_URL -> decodeBase64(encoding, text);
            case URL_PERCENT -> decodeUrlPercent(text);
        };
    }

    /**
     * Decodes standard or URL-safe Base64 text.
     *
     * @param encoding the Base64 encoding variant
     * @param text the encoded text
     * @return the decoded binary data
     * @throws IllegalArgumentException if the encoding is unsupported or the input is malformed
     */
    private static byte[] decodeBase64(DataEncoding encoding, String text) {
        Base64.Decoder decoder =
                switch (encoding) {
                    case BASE64 -> Base64.getDecoder();
                    case BASE64_URL -> Base64.getUrlDecoder();
                    default ->
                            throw new IllegalArgumentException("Encoding must be a Base64 variant");
                };

        try {
            return decoder.decode(text);
        } catch (IllegalArgumentException exception) {
            throw new IllegalArgumentException(
                    "Invalid "
                            + encoding
                            + " input: contains illegal characters or incorrect padding.",
                    exception);
        }
    }

    /**
     * Decodes a hexadecimal representation into binary data.
     *
     * @param text the hexadecimal input
     * @return the decoded binary data
     * @throws IllegalArgumentException if the input contains non-hexadecimal characters or an odd
     *     number of characters
     */
    private static byte[] decodeHex(String text) {
        for (int i = 0; i < text.length(); i++) {
            if (!HexFormat.isHexDigit(text.charAt(i))) {
                throw new IllegalArgumentException(
                        "Hexadecimal input contains non-hexadecimal characters.");
            }
        }

        if (text.length() % 2 != 0) {
            throw new IllegalArgumentException(
                    "Hexadecimal input contains an odd number of characters.");
        }

        return HexFormat.of().parseHex(text);
    }

    /**
     * Converts a URL percent-encoded representation into raw binary data.
     *
     * <p>Percent escapes must contain exactly two hexadecimal digits. Both uppercase and lowercase
     * hexadecimal digits are accepted.
     *
     * <p>Unencoded visible ASCII characters are preserved. A literal plus sign is interpreted as a
     * plus sign rather than a space.
     *
     * <p>Unencoded whitespace, control characters, and non-ASCII characters are rejected. Percent
     * escapes are decoded exactly once.
     *
     * @param text the percent-encoded representation
     * @return the decoded binary data
     * @throws IllegalArgumentException if the input contains malformed percent escapes or
     *     unsupported unencoded characters
     */
    private static byte[] decodeUrlPercent(String text) {
        ByteArrayOutputStream result = new ByteArrayOutputStream();

        int offset = 0;

        while (offset < text.length()) {
            char current = text.charAt(offset);

            if (current == '%') {
                if (text.length() - offset < 3
                        || !HexFormat.isHexDigit(text.charAt(offset + 1))
                        || !HexFormat.isHexDigit(text.charAt(offset + 2))) {

                    throw new IllegalArgumentException("Invalid percent escape at index " + offset);
                }

                int value = HexFormat.fromHexDigits(text, offset + 1, offset + 3);

                result.write(value);
                offset += 3;

            } else {
                if (current < 0x21 || current > 0x7e) {
                    throw new IllegalArgumentException("Unencoded character at index " + offset);
                }

                result.write(current);
                offset++;
            }
        }

        return result.toByteArray();
    }

    /**
     * Converts Unicode text into UTF-8 bytes without silently replacing malformed Unicode
     * sequences.
     *
     * @param text the text to convert
     * @return the resulting UTF-8 bytes
     * @throws IllegalArgumentException if the text contains malformed Unicode sequences
     */
    private static byte[] decodeUtf8(String text) {
        try {
            ByteBuffer buffer = StandardCharsets.UTF_8.newEncoder().encode(CharBuffer.wrap(text));

            byte[] result = new byte[buffer.remaining()];
            buffer.get(result);

            return result;

        } catch (CharacterCodingException e) {
            throw new IllegalArgumentException("Input cannot be represented as UTF-8", e);
        }
    }

    /**
     * Converts binary data into the selected textual representation.
     *
     * <p>Hexadecimal output uses lowercase characters. Base64 output uses the standard alphabet and
     * includes padding where required.
     *
     * <p>The supplied byte array is not modified.
     *
     * @param encoding the desired output encoding
     * @param data the binary data to encode
     * @return the encoded textual representation
     * @throws NullPointerException if either parameter is null
     * @throws IllegalArgumentException if the data cannot be represented using the selected
     *     encoding
     */
    public static String encode(DataEncoding encoding, byte[] data) {
        Objects.requireNonNull(encoding, "Encoding cannot be null");
        Objects.requireNonNull(data, "Data cannot be null");

        return switch (encoding) {
            case UTF8 -> encodeUtf8(data);
            case HEX -> HexFormat.of().formatHex(data);
            case BASE64, BASE64_URL -> encodeBase64(encoding, data, true);
            case URL_PERCENT -> encodeUrlPercent(data);
        };
    }

    /**
     * Encodes binary data using standard or URL-safe Base64 with configurable padding.
     *
     * <p>When padding is enabled, the encoded representation includes trailing padding characters
     * where required. When padding is disabled, those characters are omitted.
     *
     * @param encoding the Base64 encoding variant
     * @param data the binary data to encode
     * @param includePadding whether to include padding characters when required
     * @return the encoded Base64 representation
     * @throws NullPointerException if the encoding or data is null
     * @throws IllegalArgumentException if the encoding is not a Base64 variant
     */
    public static String encodeBase64(DataEncoding encoding, byte[] data, boolean includePadding) {

        Objects.requireNonNull(encoding, "Encoding cannot be null");
        Objects.requireNonNull(data, "Data cannot be null");

        Base64.Encoder encoder =
                switch (encoding) {
                    case BASE64 -> Base64.getEncoder();
                    case BASE64_URL -> Base64.getUrlEncoder();
                    default ->
                            throw new IllegalArgumentException("Encoding must be a Base64 variant");
                };

        if (!includePadding) {
            encoder = encoder.withoutPadding();
        }

        return encoder.encodeToString(data);
    }

    /**
     * Converts binary data into a URL percent-encoded representation.
     *
     * <p>Unreserved ASCII characters are preserved. All other byte values are represented using a
     * percent sign followed by two uppercase hexadecimal digits.
     *
     * <p>No character encoding transformations are performed.
     *
     * @param data the binary data to encode
     * @return the percent-encoded representation
     * @see <a href="https://www.rfc-editor.org/rfc/rfc3986">RFC 3986</a>
     */
    private static String encodeUrlPercent(byte[] data) {
        StringBuilder result = new StringBuilder();
        HexFormat hex = HexFormat.of().withUpperCase();

        for (byte value : data) {
            int unsigned = Byte.toUnsignedInt(value);

            if (isUnreserved(unsigned)) {
                result.append((char) unsigned);
            } else {
                result.append('%');
                hex.toHexDigits(result, value);
            }
        }

        return result.toString();
    }

    /**
     * Interprets binary data as UTF-8 text without silently replacing malformed byte sequences.
     *
     * @param data the UTF-8 bytes to convert
     * @return the decoded Unicode text
     * @throws IllegalArgumentException if the data is not valid UTF-8
     */
    private static String encodeUtf8(byte[] data) {
        try {
            return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(data)).toString();

        } catch (CharacterCodingException e) {
            throw new IllegalArgumentException("Data is not valid UTF-8", e);
        }
    }

    /**
     * Determines whether an unsigned byte value represents an unreserved ASCII character as defined
     * in RFC 3986, Section 2.3.
     *
     * @param value the unsigned byte value to examine
     * @return true if the value represents an unreserved ASCII character
     * @see <a href="https://www.rfc-editor.org/rfc/rfc3986">RFC 3986</a>
     */
    private static boolean isUnreserved(int value) {
        return (value >= 'A' && value <= 'Z')
                || (value >= 'a' && value <= 'z')
                || (value >= '0' && value <= '9')
                || value == '-'
                || value == '.'
                || value == '_'
                || value == '~';
    }
}
