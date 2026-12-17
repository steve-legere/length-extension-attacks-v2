# Length Extension Attacks V2

> **Work in progress — functional MD5 and SHA-1 prototype.** The extension loads in Burp Suite and supports manual MD5 length extension operations. Additional algorithms, digest encoding support and native request integration remain under development. It is not yet a stable release.

Length Extension Attacks V2 is a Java rewrite of the
original [Length Extension Attacks](https://github.com/PortSwigger/length-extension-attacks) Burp Suite extension. Its objectives are to modernize the extension using the Montoya API, expand algorithm support and reduce manual work when testing vulnerable secret-prefix hash constructions in authorized security assessments.

## Current functionality

- Manual MD5 length extension with a user-supplied secret-length assumption.
- Independent message and append-data inputs in UTF-8, hexadecimal, Base64, Base64URL or RFC 3986 URL percent encoding.
- Binary-safe extended message output in hexadecimal, Base64, Base64URL or URL percent encoding.
- Automatic digest input encoding detection with manual override for hexadecimal, Base64, Base64URL and URL percent encoding.
- Live digest validation, manual algorithm selection and compatible algorithm suggestions.
- Independent digest output encoding in hexadecimal, Base64, Base64URL or URL percent encoding.
- Automatic matching of the original digest encoding, hexadecimal capitalization and Base64 padding conventions.
- Cached results, independent dynamic digest and message output re-encoding, and clipboard controls.
- Dedicated Burp Suite tab using the Montoya API.

The underlying codec supports padded and unpadded Base64 and Base64URL, including configurable output padding. Automatic digest input encoding detection, manual encoding selection and independent digest output encoding are available in the GUI. Matching the original digest representation, including hexadecimal capitalization and Base64 padding, remains under development.

## Development roadmap

### Core functionality

- [x] Algorithm-independent application service and binary request/result models
- [x] MD5 engine, single secret-length assumption and extended message generation
- [x] Binary-safe message encoding and decoding, including Base64URL
- [x] Configurable Base64 and Base64URL output padding at the codec level
- [x] Live hexadecimal digest validation and algorithm suggestions
- [x] Single-layer digest encoding detection with deterministic precedence and explicit handling of unrecognized representations
- [x] Consistent binary digest validation, algorithm suggestions and error feedback
- [x] Integrated automatic and explicit digest validation (backend)
- [x] Automatic digest encoding detection in the GUI with manual override
- [x] Independent digest input and output encoding controls
- [x] Match original digest representation, including hexadecimal capitalization and Base64 padding
- [ ] Secret-length range and batch generation

### Hash algorithm support

- [x] MD5
- [x] SHA-1
- [ ] SHA-256
- [ ] SHA-512
- [ ] MD4
- [ ] RIPEMD-160
- [ ] SHA-0
- [ ] Whirlpool

### Burp Suite integration

- [x] Java extension using the Montoya API with a dedicated length extension tab
- [x] Independent message encoding selectors, dynamic output re-encoding and clipboard controls
- [x] Digest encoding selectors, automatic detection and output representation controls
- [ ] Native Intruder integration with correlated message and digest payloads
- [ ] HTTP request context-menu integration and parameter extraction
- [ ] Complete migration of legacy functionality and reduce manual copying between Burp tools

### Testing and release

- [x] Automated JUnit testing framework and Gradle build
- [x] MD5 validation against independent reference implementations and RFC 1321 vectors
- [x] Manual MD5 and message encoding integration testing in Burp Suite
- [x] Binary digest migration regression tests and defensive copying validation
- [x] Codec and end-to-end message encoding interoperability tests, including Base64URL and unpadded inputs
- [x] Digest encoding detection, precedence, interoperability and ambiguity testing
- [x] Integrated automatic and explicit digest validation, including manual override, no-fallback behaviour and malformed input testing
- [x] Binary digest length validation and algorithm candidate identification tests
- [x] SHA-1 end-to-end digest and message encoding interoperability tests
- [ ] Validate additional hash algorithms against independent reference implementations
- [ ] Complete Burp integration testing, optimization and final regression testing
- [ ] Publish usage and installation documentation
- [ ] Initial stable release and BApp Store submission

### Optional future enhancements

- [ ] Additional algorithms, such as SM3
- [ ] Known-key HMAC recomputation as a separate operation (not a length extension attack)

## Scope

The extension targets conventional length extension against vulnerable hash constructions. Automatic digest encoding
detection uses deterministic precedence: URL percent encoding, hexadecimal, Base64URL, and standard Base64. Inputs that
do not resemble any supported encoding are reported as unrecognized. Detection does not guarantee successful decoding,
and alternative encodings are not automatically attempted when decoding or digest length validation fails. Detection is
heuristic and limited to a single encoding layer, without automatic fallback when decoding or digest length validation
fails. Nested encodings, proprietary alphabets, automatic token parsing and vulnerability identification are outside the
initial scope. The tester is responsible for selecting the algorithm and determining the exact authenticated message
bytes. HMAC is not vulnerable to conventional length extension.

## Technology stack

- Java 21 (target)
- Burp Suite Montoya API
- Gradle
- JUnit 5
- Spotless

## Development build

```bash
./gradlew clean build
```

The extension JAR is generated in `build/libs/`. Load it as a Java extension through Burp Suite's Extensions tab for development testing.

## Contributing

Contributions are welcome! If you're interested in adding support for a new hash algorithm, see the [Contribution Guidelines](CONTRIBUTING.md) for implementation conventions, integration steps and testing requirements.

## License

Apache License 2.0. See [LICENSE](LICENSE) for details.
