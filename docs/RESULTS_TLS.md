# Results: TLS
**Key exchange is hybrid on Java 27 or later; certificate verification is classical**

To secure the TLS connection between jwt-client and jwt-creator several things have to happen:

* cert-auth must issue hybrid or quantum-secure certificates
* jwt-creator must understand and present these in the TLS stack
* jwt-client must validate these correctly in the TLS stack
* jwt-verifier must be able to validate them manually

We proceeded as follows:

1. Crypto agility: outsource as much conversion work as possible, as little hard coding as possible
   * A major problem was key generation, as some required parameters are defined in algorithm-specific classes
   * In the end, we solved this using a custom library that knows the relevant algorithms and sets default parameters
2. We extended the functionality of our library to provide verification options for jwt-verifier
   * Each construction of a KeyPair, Verifier or Signer object should only take place via the library

However, we cannot currently solve the thrid and fourth points from the initial list. Our approach establishes TLS connections using JSSE (Java Secure Socket Extension) providers, and while Bouncy Castle offers its own implementation (BCJSSE), even the latest version (176b02 at the time of development) does not support quantum-safe algorithms.

However, we have changed our TLS connections so that they are explicitly based on BCJSSE, so that this functionality can be added with future versions of BouncyCastle if necessary

In later steps, we were able to generate hybrid certificates with our library. These are currently only recognized by our stack as classic certificates and are used accordingly. This demonstrates the potential for backwards-compatibility.

In the future, we could update the TLS stack without further changes to the certificates to establish quantum-safe TLS connections.

## Hybrid key exchange

jwt-client and jwt-creator now create their TLS contexts with `SSLContext.getInstance("TLS")` instead of `"TLSv1.2"`, using the JDK's own TLS provider. Their containers run Java 27, which enables TLS 1.3 and offers the hybrid group X25519MLKEM768 (X25519 combined with ML-KEM-768, FIPS 203) first by default ([JEP 527](https://openjdk.org/jeps/527)). The two services therefore negotiate TLS 1.3 with X25519MLKEM768.

Classical groups stay enabled, so older peers keep working: a TLS 1.2 client or server, or a TLS 1.3 peer offering only classical groups, connects with x25519. On earlier Java releases, such as Java 17, the same code negotiates TLS 1.3 with a classical group.

Bouncy Castle (1.74) is still used for certificates and signatures. Its TLS provider is not used for these connections, because no Bouncy Castle release offers X25519MLKEM768 while still supporting the pre-standard Dilithium5 signatures this prototype uses.

`jwt-client/src/test/java/ch/migros/quantumproto/HybridTlsKeyExchangeTest.java` checks the negotiated protocol and group from the handshake bytes, for the two services and for older and classical-only peers.
