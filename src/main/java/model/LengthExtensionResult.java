package model;

import java.util.Objects;

public record LengthExtensionResult(byte[] extendedMessage, String extendedDigest) {

    public LengthExtensionResult {
        Objects.requireNonNull(extendedMessage, "Extended message cannot be null");
        Objects.requireNonNull(extendedDigest, "Extended digest cannot be null");

        extendedMessage = extendedMessage.clone();
    }

    @Override
    public byte[] extendedMessage() {
        return extendedMessage.clone();
    }
}
