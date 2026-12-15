# Length Extension Attacks V2

> **Work in progress — functional MD5 prototype.** The extension loads in Burp Suite and supports manual MD5 length extension operations. Additional algorithms, digest encoding support and native request integration remain under development. It is not yet a stable release.

Length Extension Attacks V2 is a Java rewrite of the original [Length Extension Attacks](https://github.com/PortSwigger/length-extension-attacks) Burp Suite extension. Its objectives are to modernize the extension using the Montoya API, expand algorithm support and reduce manual work when testing vulnerable secret-prefix hash constructions in authorized security assessments.

## Current functionality

- MD5 length extension with a user-supplied secret-length assumption.
- Independent UTF-8, hexadecimal, Base64 and URL percent-encoded message inputs.
- Hexadecimal digest input and output, with live format validation and supported algorithm suggestions.
- Binary-safe extended message output in hexadecimal, Base64 or URL percent encoding.
- Cached results, dynamic output re-encoding and clipboard controls.
- Dedicated Burp Suite tab using the Montoya API.

## Development roadmap

### Core functionality

- [x] Algorithm-independent application service and MD5 engine
- [x] Single secret-length assumption and extended message generation
- [x] Binary-safe message encoding and decoding
- [x] Live digest validation and algorithm suggestions
- [ ] Migrate internal digest representations from hexadecimal strings to raw bytes
- [ ] Support Base64URL and padded/unpadded Base64
- [ ] Single-layer digest encoding detection with manual override
- [ ] Suggest algorithms using decoded digest length; remove automatic algorithm selection
- [ ] Independent digest encoding controls, including matching the original representation
- [ ] Secret-length range and batch generation

### Hash algorithm support

- [x] MD5
- [ ] SHA-1
- [ ] SHA-256
- [ ] SHA-512
- [ ] MD4
- [ ] RIPEMD-160
- [ ] SHA-0
- [ ] Whirlpool

### Burp Suite integration

- [x] Java-based architecture using the Montoya API
- [x] Dedicated length extension interface
- [x] Clipboard controls and dynamic output encoding
- [ ] Complete migration of legacy functionality
- [ ] HTTP request context-menu integration and parameter extraction
- [ ] Native Intruder integration with correlated message and digest outputs
- [ ] Reduce manual copying and pasting between Burp tools

### Testing and release

- [x] Automated testing framework
- [x] MD5 validation against independent reference implementations
- [x] Initial manual validation in Burp Suite
- [ ] Complete MD5 baseline integration testing
- [ ] Regression testing for binary digest migration and encoding interoperability
- [ ] Validate all additional algorithms against independent implementations
- [ ] Complete integration and regression testing
- [ ] Publish usage and installation documentation
- [ ] Initial stable release and BApp Store submission

### Optional future enhancements

- [ ] Additional algorithms, such as SM3
- [ ] Known-key HMAC recomputation as a separate operation (not a length extension attack)

## Scope

The extension targets conventional length extension against vulnerable hash constructions. Automatic digest encoding detection will prefer hexadecimal for any non-empty ASCII hex-only input, regardless of letter case, and will be limited to a single decoding layer; nested encodings, proprietary alphabets, automatic token parsing and vulnerability identification are outside the initial scope. The tester is responsible for selecting the algorithm and determining the exact authenticated message bytes. HMAC is not vulnerable to conventional length extension.

## Technology stack

- Java 21 (target)
- Burp Suite Montoya API
- Gradle
- JUnit 5

## Development build

```bash
./gradlew clean build
```

The extension JAR is generated in `build/libs/`. Load it as a Java extension through Burp Suite's Extensions tab for development testing.

## License

Apache License 2.0. See [LICENSE](LICENSE) for details.
