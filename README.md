# Length Extension Attacks V2

> **Work in progress — not yet usable.** This extension is under active development and is not ready for operational use in Burp Suite.

Length Extension Attacks V2 is a Java-based rewrite of the original [Length Extension Attacks](https://github.com/PortSwigger/length-extension-attacks) Burp Suite extension. The project aims to modernize the extension using the Montoya API, expand its cryptographic capabilities, and integrate length extension testing more closely with Burp Suite's native workflows.

## Development roadmap

### Core functionality

- [x] Algorithm-agnostic length extension engine
- [x] Secret-length guessing and extended message generation
- [x] Binary-safe data handling and configurable encodings (UTF-8, hexadecimal, Base64, percent-encoding)
- [ ] Complete end-to-end validation across supported algorithms and encodings

### Hash algorithm support

- [x] MD5
- [ ] SHA-1
- [ ] SHA-256
- [ ] SHA-512
- [ ] MD4
- [ ] Additional algorithms (e.g., RIPEMD-160, Whirlpool and SM3)

### Burp Suite integration

- [x] Establish Java-based extension architecture using the Montoya API
- [ ] Complete migration of legacy extension functionality
- [ ] Dedicated graphical interface for length extension attacks
- [ ] HTTP request context-menu integration and parameter extraction
- [ ] Native Intruder payload generation and processing
- [ ] Minimize manual copying and pasting between Burp Suite tools

### Testing and release

- [x] Establish automated unit testing framework
- [ ] Validate supported algorithms against independent reference implementations
- [ ] Complete integration and regression testing
- [ ] Publish usage documentation and installation instructions
- [ ] Initial stable release

## Technology stack

- Java 21
- Burp Suite Montoya API
- Gradle
- JUnit 5

## License

Apache License 2.0. See [LICENSE](LICENSE) for details.
