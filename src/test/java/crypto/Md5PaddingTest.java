package crypto;

import java.util.HexFormat;

public class Md5PaddingTest {

    public static void main(String[] args) {

        long[] testLengths = {0, 3, 55, 56, 63, 64, 67};

        for (long messageLength : testLengths) {

            byte[] padding = Md5Padding.generate(messageLength);

            long totalLength = messageLength + padding.length;

            System.out.println("Message length: " + messageLength);
            System.out.println("Padding length: " + padding.length);
            System.out.println("Padding hex: "
                    + HexFormat.of().formatHex(padding));
            System.out.println("Total message length: " + totalLength);
            System.out.println("Block aligned: " + (totalLength % 64 == 0));
            System.out.println();
        }
    }
}