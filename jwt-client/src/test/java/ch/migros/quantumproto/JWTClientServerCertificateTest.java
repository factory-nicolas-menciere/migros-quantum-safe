package ch.migros.quantumproto;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Date;
import java.util.List;
import java.util.Properties;
import java.util.concurrent.CopyOnWriteArrayList;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.pkcs.Attribute;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jsse.provider.BouncyCastleJsseProvider;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;

import ch.migros.quantumproto.hybrid.HybridCertificateBuilder;
import ch.migros.quantumproto.hybrid.NestedPrivateKey;
import ch.migros.quantumproto.hybrid.NestedPublicKey;
import ch.migros.quantumproto.util.CertificateUtils;
import ch.migros.quantumproto.util.KeyGenUtils;
import ch.migros.quantumproto.util.SignatureUtils;

/**
 * Runs the real /run-interaction/ handler against a local HTTPS stand-in for
 * jwt-creator, configured like JWTCreatorApp.start_server, with certificates
 * built from the shipped crypto_config.ini files.
 */
class JWTClientServerCertificateTest {
    private static String tlsCaAlg;
    private static String creatorTlsAlg;
    private static KeyPair caKeys;
    private static X509CertificateHolder caCert;
    private static int serial = 2;

    private static HttpServer verifier;
    private static URL verifierUrl;

    @BeforeAll
    static void setUp() throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        Security.addProvider(new BouncyCastleJsseProvider());

        tlsCaAlg = loadConfig("../cert-auth/crypto_config.ini").getProperty("TLS_SIG_ALG").trim();
        creatorTlsAlg = loadConfig("../jwt-creator/crypto_config.ini").getProperty("TLS_SIG_ALG").trim();

        caKeys = KeyGenUtils.generateKeyPair(tlsCaAlg);
        caCert = selfSigned(tlsCaAlg, caKeys);

        verifier = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        verifier.createContext("/jwt-verify/", t -> {
            byte[] resp = "verified".getBytes(StandardCharsets.UTF_8);
            t.getRequestBody().readAllBytes();
            t.getResponseHeaders().set("Content-Type", "text/plain");
            t.sendResponseHeaders(200, resp.length);
            try (OutputStream os = t.getResponseBody()) {
                os.write(resp);
            }
        });
        verifier.start();
        verifierUrl = new URL("http://127.0.0.1:" + verifier.getAddress().getPort() + "/jwt-verify/");
    }

    @AfterAll
    static void tearDown() {
        if (verifier != null)
            verifier.stop(0);
    }

    @Test
    void hybridCertificateFromShippedConfigIsTrusted() throws Exception {
        KeyPair leafKeys = KeyGenUtils.generateKeyPair(creatorTlsAlg);
        X509CertificateHolder leaf = CertificateUtils.signCert(leafBuilder(leafKeys), tlsCaAlg, caKeys);

        Outcome o = interact(leaf, leafKeys.getPrivate(), caCert);
        assertEquals(200, o.status(), o.body());
        assertEquals(List.of("hello"), o.received());
    }

    @Test
    void certificateWithoutAlternativeSignatureIsRefused() throws Exception {
        // Signed with the CA's RSA key only: passes the classical PKIX check
        KeyPair leafKeys = KeyGenUtils.generateKeyPair(creatorTlsAlg);
        X509CertificateHolder leaf = CertificateUtils.signCert(leafBuilder(leafKeys), "SHA256WITHRSA",
                caOuterKeys());

        assertRefusedBeforeSending(interact(leaf, leafKeys.getPrivate(), caCert),
                "certificate without the alternative (Falcon) signature");
    }

    @Test
    void certificateWithForgedAlternativeSignatureIsRefused() throws Exception {
        // RSA signature from the real CA key, Falcon signature from a different key
        KeyPair leafKeys = KeyGenUtils.generateKeyPair(creatorTlsAlg);
        String innerAlg = tlsCaAlg.substring(tlsCaAlg.indexOf(">>>") + 3);
        PrivateKey otherPq = KeyGenUtils.generateKeyPair(innerAlg).getPrivate();
        X509CertificateHolder leaf = leafBuilder(leafKeys).build(
                SignatureUtils.getContentSignerBuilder("SHA256WITHRSA").build(caOuterKeys().getPrivate()), false,
                SignatureUtils.getContentSignerBuilder(innerAlg).build(otherPq));

        assertRefusedBeforeSending(interact(leaf, leafKeys.getPrivate(), caCert),
                "certificate with a forged alternative signature");
    }

    @Test
    void classicalOnlyTlsRootKeepsWorking() throws Exception {
        // A deployment that sets cert-auth's TLS_SIG_ALG to a classical value has no
        // alternative signature to check; the handshake check alone applies.
        KeyPair rootKeys = KeyGenUtils.generateKeyPair("SHA256WITHRSA");
        X509CertificateHolder root = selfSigned("SHA256WITHRSA", rootKeys);
        KeyPair leafKeys = KeyGenUtils.generateKeyPair("SHA256WITHRSA");
        X509CertificateHolder leaf = CertificateUtils.signCert(leafBuilder(leafKeys, "SHA256WITHRSA"),
                "SHA256WITHRSA", rootKeys);

        Outcome o = interact(leaf, leafKeys.getPrivate(), root, root);
        assertEquals(200, o.status(), o.body());
        assertEquals(List.of("hello"), o.received());
    }

    @Test
    void certificateFromAnotherCaIsRefused() throws Exception {
        KeyPair otherCa = KeyGenUtils.generateKeyPair(tlsCaAlg);
        KeyPair leafKeys = KeyGenUtils.generateKeyPair(creatorTlsAlg);
        X509CertificateHolder leaf = CertificateUtils.signCert(leafBuilder(leafKeys), tlsCaAlg, otherCa);

        assertRefusedBeforeSending(interact(leaf, leafKeys.getPrivate(), selfSigned(tlsCaAlg, otherCa)),
                "certificate from another CA");
    }

    // ---- helpers ----

    record Outcome(int status, String body, List<String> received) {
    }

    static void assertRefusedBeforeSending(Outcome o, String what) {
        assertTrue(o.received().isEmpty(), what + ": message was SENT to jwt-creator " + o.received());
        assertEquals(500, o.status(), what + ": " + o.body());
    }

    static Properties loadConfig(String path) throws Exception {
        Properties p = new Properties();
        try (FileInputStream in = new FileInputStream(path)) {
            p.load(in);
        }
        return p;
    }

    static Date notBefore() {
        return new Date(System.currentTimeMillis() - 3_600_000L);
    }

    static Date notAfter() {
        return new Date(System.currentTimeMillis() + 3_600_000L);
    }

    static X509CertificateHolder selfSigned(String alg, KeyPair keys) throws Exception {
        X500Name name = new X500Name("CN=cert-auth");
        return CertificateUtils.signCert(
                HybridCertificateBuilder.createBuilder(name, BigInteger.ONE, notBefore(), notAfter(), name,
                        keys.getPublic()),
                alg, keys);
    }

    static KeyPair caOuterKeys() {
        return new KeyPair(((NestedPublicKey) caKeys.getPublic()).getOuterPublicKey(),
                ((NestedPrivateKey) caKeys.getPrivate()).getOuterPrivateKey());
    }

    /** CSR from jwt-creator, certificate template from cert-auth's SignHandler. */
    static X509v3CertificateBuilder leafBuilder(KeyPair leafKeys) throws Exception {
        return leafBuilder(leafKeys, creatorTlsAlg);
    }

    static X509v3CertificateBuilder leafBuilder(KeyPair leafKeys, String leafAlg) throws Exception {
        PKCS10CertificationRequest csr = CertificateUtils.createCertificationRequest(leafAlg, leafKeys,
                new X500Name("CN=localhost"), null);
        X509v3CertificateBuilder builder = new X509v3CertificateBuilder(new X500Name("CN=cert-auth"),
                BigInteger.valueOf(++serial), notBefore(), notAfter(), csr.getSubject(),
                csr.getSubjectPublicKeyInfo());
        for (Attribute attr : csr.getAttributes(PKCSObjectIdentifiers.pkcs_9_at_extensionRequest)) {
            for (ASN1Encodable value : attr.getAttributeValues()) {
                Extensions ext = Extensions.getInstance(value);
                for (ASN1ObjectIdentifier oid : ext.getExtensionOIDs())
                    builder.addExtension(ext.getExtension(oid));
            }
        }
        return builder;
    }

    /** TLS server set up like JWTCreatorApp.start_server. */
    static SSLContext creatorSslContext(X509CertificateHolder leaf, PrivateKey key, X509CertificateHolder root)
            throws Exception {
        SSLContext sslContext = SSLContext.getInstance("TLSv1.2");
        KeyStore ks = KeyStore.getInstance("JKS");
        ks.load(null);
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate[] chain = new X509Certificate[] {
                (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(leaf.getEncoded())),
                (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(root.getEncoded())) };
        char[] password = "test-only".toCharArray();
        ks.setKeyEntry("self-key", key, password, chain);
        KeyManagerFactory kmf = KeyManagerFactory.getInstance("PKIX", BouncyCastleJsseProvider.PROVIDER_NAME);
        kmf.init(ks, password);
        TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX", BouncyCastleJsseProvider.PROVIDER_NAME);
        tmf.init(ks);
        sslContext.init(kmf.getKeyManagers(), tmf.getTrustManagers(), new SecureRandom());
        return sslContext;
    }

    static Outcome interact(X509CertificateHolder leaf, PrivateKey leafKey, X509CertificateHolder servedRoot)
            throws Exception {
        return interact(leaf, leafKey, servedRoot, caCert);
    }

    static Outcome interact(X509CertificateHolder leaf, PrivateKey leafKey, X509CertificateHolder servedRoot,
            X509CertificateHolder clientRoot) throws Exception {
        List<String> received = new CopyOnWriteArrayList<>();
        HttpsServer creator = HttpsServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        creator.setHttpsConfigurator(new HttpsConfigurator(creatorSslContext(leaf, leafKey, servedRoot)));
        creator.createContext("/jwt-create/", t -> {
            received.add(new String(t.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] resp = "{\"jwt\":\"a.b.c\",\"cert\":\"AA\"}".getBytes(StandardCharsets.UTF_8);
            t.getResponseHeaders().add("Content-Type", "application/json");
            t.sendResponseHeaders(200, resp.length);
            try (OutputStream os = t.getResponseBody()) {
                os.write(resp);
            }
        });
        creator.start();

        HttpServer client = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        client.createContext("/run-interaction/", new InteractionHandler(clientRoot,
                new URL("https://localhost:" + creator.getAddress().getPort() + "/jwt-create/"), verifierUrl));
        client.start();
        try {
            URL url = new URL("http://127.0.0.1:" + client.getAddress().getPort() + "/run-interaction/");
            HttpURLConnection c = (HttpURLConnection) url.openConnection();
            c.setConnectTimeout(5000);
            c.setReadTimeout(20000);
            c.setRequestMethod("POST");
            c.setDoOutput(true);
            try (OutputStream os = c.getOutputStream()) {
                os.write("message=hello".getBytes(StandardCharsets.UTF_8));
            }
            int status = c.getResponseCode();
            String body;
            try (InputStream is = status == 200 ? c.getInputStream() : c.getErrorStream()) {
                body = is == null ? "" : new String(is.readAllBytes(), StandardCharsets.UTF_8);
            }
            return new Outcome(status, body, List.copyOf(received));
        } finally {
            client.stop(0);
            creator.stop(0);
        }
    }
}
