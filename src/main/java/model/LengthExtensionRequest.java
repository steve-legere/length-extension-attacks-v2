package model;

import java.util.Objects;

public record LengthExtensionRequest(
        byte[] originalMessage, String originalDigest, long secretLength, byte[] appendData) {

    public LengthExtensionRequest {
        Objects.requireNonNull(originalMessage, "Original message cannot be null");
        Objects.requireNonNull(originalDigest, "Original digest cannot be null");
        Objects.requireNonNull(appendData, "Append data cannot be null");

        if (secretLength < 0) {
            throw new IllegalArgumentException("Secret length cannot be negative");
        }

        // Defensive copying
        originalMessage = originalMessage.clone();
        appendData = appendData.clone();
    }

    @Override
    public byte[] originalMessage() {
        return originalMessage.clone();
    }

    @Override
    public byte[] appendData() {
        return appendData.clone();
    }
}
