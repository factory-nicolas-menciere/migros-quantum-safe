package ch.migros.quantumproto;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.FileInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.Security;
import java.util.Base64;
import java.util.Date;
import java.util.Properties;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.pkcs.Attribute;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.jcajce.CompositePrivateKey;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.json.JSONObject;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.sun.net.httpserver.HttpServer;

import ch.migros.quantumproto.hybrid.HybridCertificateBuilder;
import ch.migros.quantumproto.util.CertificateUtils;
import ch.migros.quantumproto.util.JWTUtils;
import ch.migros.quantumproto.util.KeyGenUtils;
import ch.migros.quantumproto.util.SignatureUtils;

/**
 * Drives the real /jwt-verify/ handler over HTTP with tokens and certificates
 * built the same way cert-auth and jwt-creator build them, using the shipped
 * crypto_config.ini files.
 */
class JWTVerifierHybridEnforcementTest {
    private static String appSigAlg;
    private static String appJsonId;
    private static String compositeSigAlg;

    private static KeyPair caKeys;
    private static X509CertificateHolder caCert;
    private static KeyPair compositeKeys;
    private static X509CertificateHolder compositeCert;
    private static KeyPair rsaKeys;
    private static X509CertificateHolder rsaCert;
    private static KeyPair pqKeys;
    private static X509CertificateHolder pqCert;
    private static int serial = 2;

    private static HttpServer server;
    private static URL endpoint;

    @BeforeAll
    static void setUp() throws Exception {
        ensureFixture();

        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/jwt-verify/", new VerifyHandler(caCert));
        server.start();
        endpoint = new URL("http://127.0.0.1:" + server.getAddress().getPort() + "/jwt-verify/");
    }

    /** Builds the CA and leaf certificates once per JVM. */
    static synchronized void ensureFixture() throws Exception {
        if (caCert != null)
            return;
        Security.addProvider(new BouncyCastleProvider());

        appSigAlg = loadConfig("../cert-auth/crypto_config.ini").getProperty("APP_SIG_ALG").trim();
        appJsonId = loadConfig("../jwt-creator/crypto_config.ini").getProperty("APP_JSON_ID").trim();
        compositeSigAlg = JWTUtils.algToSigAlgName(appJsonId);

        X500Name caName = new X500Name("CN=cert-auth");
        caKeys = KeyGenUtils.generateKeyPair(appSigAlg);
        X509v3CertificateBuilder rootBuilder = HybridCertificateBuilder.createBuilder(caName, BigInteger.ONE,
                notBefore(), notAfter(), caName, caKeys.getPublic());
        caCert = CertificateUtils.signCert(rootBuilder, appSigAlg, caKeys);

        compositeKeys = KeyGenUtils.generateKeyPair(compositeSigAlg);
        compositeCert = issue(compositeSigAlg, compositeKeys);
        rsaKeys = KeyGenUtils.generateKeyPair("SHA256WITHRSA");
        rsaCert = issue("SHA256WITHRSA", rsaKeys);
        pqKeys = KeyGenUtils.generateKeyPair("DILITHIUM5");
        pqCert = issue("DILITHIUM5", pqKeys);
    }

    static X509CertificateHolder caCert() {
        return caCert;
    }

    static X509CertificateHolder compositeCert() {
        return compositeCert;
    }

    static String shippedToken() throws Exception {
        return token(appJsonId, compositeSigAlg, compositeKeys.getPrivate());
    }

    @AfterAll
    static void tearDown() {
        if (server != null)
            server.stop(0);
    }

    @Test
    void hybridTokenFromShippedConfigIsAccepted() throws Exception {
        String jwt = token(appJsonId, compositeSigAlg, compositeKeys.getPrivate());
        assertAccepted(post(jwt, compositeCert), "normal hybrid token");
    }

    @Test
    void compositeSignatureWithOnlyTheRsaPartIsRejected() throws Exception {
        String jwt = keepSignatureParts(token(appJsonId, compositeSigAlg, compositeKeys.getPrivate()), 0);
        assertRejected(post(jwt, compositeCert), "composite signature with only the RSA part");
    }

    @Test
    void compositeSignatureWithOnlyThePostQuantumPartIsRejected() throws Exception {
        String jwt = keepSignatureParts(token(appJsonId, compositeSigAlg, compositeKeys.getPrivate()), 1);
        assertRejected(post(jwt, compositeCert), "composite signature with only the Dilithium part");
    }

    @Test
    void emptyCompositeSignatureIsRejected() throws Exception {
        String jwt = keepSignatureParts(token(appJsonId, compositeSigAlg, compositeKeys.getPrivate()));
        assertRejected(post(jwt, compositeCert), "empty composite signature");
    }

    @Test
    void rs256TokenWithRsaOnlyCertificateIsRejected() throws Exception {
        String jwt = token("RS256", "SHA256WITHRSA", rsaKeys.getPrivate());
        assertRejected(post(jwt, rsaCert), "RS256 token on an RSA-only certificate");
    }

    @Test
    void postQuantumOnlyTokenIsRejected() throws Exception {
        String jwt = token("DILI5", "DILITHIUM5", pqKeys.getPrivate());
        assertRejected(post(jwt, pqCert), "DILI5-only token (not the configured hybrid)");
    }

    @Test
    void compositeHeaderWithRsaOnlyCertificateIsRejected() throws Exception {
        // Full composite signature, but the certificate only binds the RSA key, so
        // the Dilithium half is never checked against a trusted key.
        PrivateKey composite = new CompositePrivateKey(rsaKeys.getPrivate(),
                KeyGenUtils.generateKeyPair("DILITHIUM5").getPrivate());
        String jwt = token(appJsonId, compositeSigAlg, composite);
        assertRejected(post(jwt, rsaCert), "composite token on an RSA-only certificate");
    }

    @Test
    void reorderedCompositeAlgorithmIsRejected() throws Exception {
        String jwt = token("DILI5||RS256", compositeSigAlg, compositeKeys.getPrivate());
        assertRejected(post(jwt, compositeCert), "header alg DILI5||RS256");
    }

    @Test
    void tamperedPayloadIsRejected() throws Exception {
        String[] parts = token(appJsonId, compositeSigAlg, compositeKeys.getPrivate()).split("\\.");
        String forged = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"sub\":\"anon\",\"msg\":\"forged\"}".getBytes(StandardCharsets.UTF_8));
        assertRejected(post(parts[0] + "." + forged + "." + parts[2], compositeCert), "tampered payload");
    }

    // ---- helpers ----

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

    /** Same steps as jwt-creator's CSR and cert-auth's SignHandler. */
    static X509CertificateHolder issue(String sigAlg, KeyPair keyPair) throws Exception {
        PKCS10CertificationRequest csr = CertificateUtils.createCertificationRequest(sigAlg, keyPair,
                new X500Name("CN=jwt-creator"), null);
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
        return CertificateUtils.signCert(builder, appSigAlg, caKeys);
    }

    /** Same token layout as jwt-creator's CreateHandler. */
    static String token(String headerAlg, String signingAlg, PrivateKey key) throws Exception {
        JSONObject header = new JSONObject();
        header.put("alg", headerAlg);
        header.put("typ", "JWT");
        JSONObject payload = new JSONObject();
        payload.put("sub", "anon");
        payload.put("iss", "jwt-creator");
        payload.put("msg", "hello");

        Base64.Encoder enc = Base64.getUrlEncoder().withoutPadding();
        String tbs = enc.encodeToString(header.toString().getBytes()) + "."
                + enc.encodeToString(payload.toString().getBytes());
        ContentSigner signer = SignatureUtils.getContentSignerBuilder(signingAlg).build(key);
        try (OutputStream os = signer.getOutputStream()) {
            os.write(tbs.getBytes());
        }
        return tbs + "." + enc.encodeToString(signer.getSignature());
    }

    /** Re-encodes a composite signature keeping only the listed components. */
    static String keepSignatureParts(String jwt, int... indices) throws Exception {
        String[] parts = jwt.split("\\.");
        ASN1Sequence seq = ASN1Sequence.getInstance(Base64.getUrlDecoder().decode(parts[2]));
        ASN1EncodableVector kept = new ASN1EncodableVector();
        for (int i : indices)
            kept.add(seq.getObjectAt(i));
        String sig = Base64.getUrlEncoder().withoutPadding().encodeToString(new DERSequence(kept).getEncoded());
        return parts[0] + "." + parts[1] + "." + sig;
    }

    record Result(int status, String body) {
        boolean accepted() {
            return status == 200 && body.startsWith("I'm glad you got that signed");
        }
    }

    static Result post(String jwt, X509CertificateHolder cert) throws Exception {
        return post(endpoint, jwt, cert);
    }

    static Result post(URL url, String jwt, X509CertificateHolder cert) throws Exception {
        JSONObject req = new JSONObject();
        req.put("jwt", jwt);
        req.put("cert", Base64.getUrlEncoder().withoutPadding().encodeToString(cert.getEncoded()));

        HttpURLConnection c = (HttpURLConnection) url.openConnection();
        c.setConnectTimeout(5000);
        // The unchanged handler sends no response when a signature check throws
        c.setReadTimeout(4000);
        c.setRequestMethod("POST");
        c.setDoOutput(true);
        try (OutputStream os = c.getOutputStream()) {
            os.write(req.toString().getBytes(StandardCharsets.UTF_8));
        }
        try {
            int status = c.getResponseCode();
            String body = "";
            if (status == 200) {
                try (InputStream is = c.getInputStream()) {
                    body = new String(is.readAllBytes(), StandardCharsets.UTF_8);
                }
            }
            return new Result(status, body);
        } catch (SocketTimeoutException e) {
            return new Result(-1, "no response");
        } finally {
            c.disconnect();
        }
    }

    static void assertAccepted(Result r, String what) {
        assertTrue(r.accepted(), what + " should be accepted, got HTTP " + r.status());
    }

    static void assertRejected(Result r, String what) {
        assertFalse(r.accepted(), what + " was ACCEPTED (HTTP " + r.status() + ")");
    }
}
