# Contributing a new hash algorithm

Thanks for contributing to Length Extension Attacks V2! This guide covers what to include in a pull request that adds a new hash algorithm.

## 1. Before getting started

Make sure the algorithm supports the type of length extension implemented by this project: continuing a hash from a known digest and an assumed secret-prefix length. The digest must expose the chaining state needed to continue hashing. Truncated digests and other constructions may require a different approach and should be discussed before implementation.

Use the existing hash algorithm implementations as examples. The project targets Java 21 and uses Gradle, JUnit 5 and Spotless.

## 2. Files to add

Each algorithm must have its own implementation and tests. Using SHA-256 as a naming example:

| Implementation (`src/main/java/crypto/`) | Tests (`src/test/java/crypto/`) |
|---|---|
| `Sha256Padding.java` | `Sha256PaddingTest.java` |
| `Sha256State.java` | `Sha256StateTest.java` |
| `Sha256Compression.java` | `Sha256CompressionTest.java` |
| `Sha256LengthExtension.java` | `Sha256LengthExtensionTest.java` |

Also add an algorithm-specific interoperability test under `src/test/java/logic/`, such as `Sha256EncodingInteroperabilityTest.java`.

### Implementation responsibilities

| Class | What it should do |
|---|---|
| Padding | Generate padding for a given message length, including the correct length field and byte order. |
| State | Define the initial chaining state and convert between that state and raw digest bytes. |
| Compression | Process one complete message block and return the updated chaining state. |
| Length extension | Reconstruct glue padding, continue hashing, and return the extended message and digest using the existing binary request and result models. |

Keep each algorithm self-contained, even when parts of its implementation resemble another algorithm. Readable, specification-aligned code is preferred over shared cryptographic abstractions. Do not make one algorithm depend on another simply to avoid duplication.

Include Javadoc for new classes and methods, reference the relevant algorithm specification, and clearly comment intentional integer wraparound, narrowing conversions and checked length calculations. Keep cryptographic code independent of Swing, Burp Suite and textual encodings.

## 3. Connect the algorithm to the application

| Existing file | Required change |
|---|---|
| `src/main/java/model/HashAlgorithm.java` | Register the algorithm and its digest length in bytes. |
| `src/main/java/logic/LengthExtensionService.java` | Add a switch branch delegating to the new length extension implementation. |
| `src/test/java/logic/LengthExtensionServiceTest.java` | Test service dispatch and rejection of incompatible digest lengths. |
| `src/test/java/logic/DigestValidatorTest.java` | Update supported lengths, algorithm metadata and expected candidate lists. |
| `src/test/java/logic/DigestInputValidatorTest.java` | Cover the new digest length and update any affected validation expectations. |

The algorithm selector and digest encoding controls should work automatically. GUI changes are not normally required.

Remember that different algorithms can produce digests of the same length. Validation should suggest all compatible supported algorithms, without automatically selecting one. Equal-length digests cannot be distinguished by length alone.

## 4. Testing expectations

Tests should cover:

- **Padding:** empty messages, block boundaries, correct length-field serialization, and applicable message length limits.
- **State:** standard initialization values, digest serialization and reconstruction, invalid digest lengths and independence from mutable byte arrays.
- **Compression:** published reference vectors and single-block and multi-block hashing, including binary messages.
- **Length extension:** independently constructed expected glue padding, empty and nonempty inputs, correct and incorrect secret-length assumptions, and overflow or invalid input handling.
- **Integration:** correct service dispatch, digest validation, shared-length candidate suggestions where applicable, automatic and explicit digest decoding, independent output encodings, and matching the original representation.

Compare cryptographic results with an independent implementation or published reference vectors. For example, use Java's `MessageDigest` where the algorithm is available. Do not generate expected results using the implementation being tested.

Run the full build before submitting:

```bash
./gradlew clean spotlessApply test javadoc build
```

Load the extension in Burp Suite or run the standalone GUI preview. Verify that the new algorithm is selectable, a known reference operation produces the expected result, output encoding changes work, and selecting a different algorithm invalidates any cached result.

## 5. Pull request checklist

- [ ] The new algorithm is implemented independently and documented.
- [ ] All required implementation, test and integration files are included or updated.
- [ ] Cryptographic results have been checked against independent references.
- [ ] All existing and new tests pass, and the build and Javadoc generation succeed.
- [ ] The new algorithm has been manually tested through the GUI.
- [ ] The PR description summarizes the algorithm, testing performed and any known limitations.
- [ ] Changes are focused on a single implementation/concept/algorithm

If anything is unclear or an algorithm requires a different design, open an issue to discuss it. Contributions do not need to be complicated; a clear, correct implementation with good tests is the goal.