package logic;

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
            case HEX -> HexFormat.of().parseHex(text);
            case BASE64 -> Base64.getDecoder().decode(text);
        };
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
            case BASE64 -> Base64.getEncoder().encodeToString(data);
        };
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
}
