package logic;

import static org.junit.jupiter.api.Assertions.*;

import model.DataEncoding;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class DigestEncodingDetectorTest {

    @ParameterizedTest
    @CsvSource({
        "900150983cd24fb0d6963f7d28e17f72, HEX",
        "900150983CD24FB0D6963F7D28E17F72, HEX",
        "DeAdBeEf, HEX",
        "0123456789, HEX",
        "abc, HEX",
        "a, HEX",
        "kAFQmDzST7DWlj99KOF/cg==, BASE64",
        "kAFQmDzST7DWlj99KOF/cg, BASE64",
        "SGVsbG8=, BASE64",
        "SGVsbG8, BASE64",
        "kAFQmDzST7DWlj99KOF_cg==, BASE64_URL",
        "kAFQmDzST7DWlj99KOF_cg, BASE64_URL",
        "-w==, BASE64_URL",
        "%90%01%50%98, URL_PERCENT",
        "%ff%ab, URL_PERCENT",
        "abc%20def, URL_PERCENT"
    })
    void testEncodingDetection(String text, DataEncoding expectedEncoding) {

        assertEquals(expectedEncoding, DigestEncodingDetector.detect(text));
    }

    @ParameterizedTest
    @CsvSource({
        "deadbeef, HEX",
        "ABCDEF, HEX",
        "abc%20def_, URL_PERCENT",
        "abc%20def-, URL_PERCENT",
        "abc%20def+, URL_PERCENT",
        "abc%20def/, URL_PERCENT"
    })
    void testDetectionPrecedence(String text, DataEncoding expectedEncoding) {

        assertEquals(expectedEncoding, DigestEncodingDetector.detect(text));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "   ", "\t", "\n"})
    void testBlankInput(String text) {
        assertThrows(IllegalArgumentException.class, () -> DigestEncodingDetector.detect(text));
    }

    @Test
    void testNullInput() {
        assertThrows(NullPointerException.class, () -> DigestEncodingDetector.detect(null));
    }
}
