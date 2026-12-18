package logic;

import crypto.Md5LengthExtension;
import crypto.Sha1LengthExtension;
import crypto.Sha256LengthExtension;
import crypto.Sha512LengthExtension;
import java.util.Objects;
import model.HashAlgorithm;
import model.LengthExtensionRequest;
import model.LengthExtensionResult;

/**
 * Provides an algorithm-independent interface for performing hash length extension operations.
 *
 * <p>Delegates cryptographic operations to the implementation associated with the selected hashing
 * algorithm.
 *
 * <p>This service is stateless and independent of the user interface and Burp Suite integration
 * layers.
 */
public final class LengthExtensionService {

    /** Creates a stateless length extension service. */
    public LengthExtensionService() {}

    /**
     * Performs a length extension operation using the selected algorithm.
     *
     * @param algorithm the hashing algorithm to use
     * @param request the parameters required for the operation
     * @return the extended message and its calculated digest
     * @throws NullPointerException if the algorithm or request is null
     * @throws IllegalArgumentException if the request contains invalid algorithm-specific
     *     parameters
     * @throws ArithmeticException if a message length or array size calculation overflows
     */
    public LengthExtensionResult extend(HashAlgorithm algorithm, LengthExtensionRequest request) {

        Objects.requireNonNull(algorithm, "Hash algorithm cannot be null");
        Objects.requireNonNull(request, "Request cannot be null");

        return switch (algorithm) {
            case MD5 -> Md5LengthExtension.extend(request);
            case SHA1 -> Sha1LengthExtension.extend(request);
            case SHA256 -> Sha256LengthExtension.extend(request);
            case SHA512 -> Sha512LengthExtension.extend(request);
        };
    }
}
