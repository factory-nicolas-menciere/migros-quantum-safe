package ch.migros.quantumproto.util;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.FileInputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.Security;
import java.util.Date;
import java.util.Properties;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.bc.BCObjectIdentifiers;
import org.bouncycastle.asn1.misc.MiscObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.Attribute;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.ContentVerifier;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import ch.migros.quantumproto.hybrid.HybridCertificateBuilder;
import ch.migros.quantumproto.hybrid.NestedPrivateKey;
import ch.migros.quantumproto.hybrid.NestedPublicKey;

/**
 * The pre-standard (round 3) post-quantum algorithms and the hybrid
 * constructions this library builds on must keep working with the pinned
 * Bouncy Castle version on the Java runtimes the services use.
 */
class BouncyCastleCompatibilityTest {
    private static final byte[] DATA = "header.payload".getBytes(StandardCharsets.UTF_8);

    @BeforeAll
    static void setUp() {
        Security.addProvider(new BouncyCastleProvider());
    }

    @ParameterizedTest
    @ValueSource(strings = { "SHA256WITHRSA", "SHA256withECDSA", "DILITHIUM5", "FALCON-1024",
            "SHA256WITHRSA||DILITHIUM5", "SHA256withECDSA||FALCON-1024" })
    void signAndVerifyRoundTrip(String alg) throws Exception {
        KeyPair keys = KeyGenUtils.generateKeyPair(alg);
        X509CertificateHolder cert = selfSigned(alg, keys);
        byte[] sig = sign(alg, keys, DATA);
        assertTrue(verify(cert, alg, DATA, sig), alg + " signature did not verify");
        assertFalse(verify(cert, alg, "header.forged".getBytes(StandardCharsets.UTF_8), sig),
                alg + " verified a signature over different data");
    }

    @Test
    void dilithium5IsStillTheRound3Algorithm() throws Exception {
        KeyPair keys = KeyGenUtils.generateKeyPair("DILITHIUM5");
        assertEquals(BCObjectIdentifiers.dilithium5,
                SubjectPublicKeyInfo.getInstance(keys.getPublic().getEncoded()).getAlgorithm().getAlgorithm());
        assertEquals(4595, sign("DILITHIUM5", keys, DATA).length, "round-3 Dilithium5 signature size");
    }

    @Test
    void falcon1024IsStillTheRound3Algorithm() throws Exception {
        KeyPair keys = KeyGenUtils.generateKeyPair("FALCON-1024");
        assertEquals(BCObjectIdentifiers.falcon_1024,
                SubjectPublicKeyInfo.getInstance(keys.getPublic().getEncoded()).getAlgorithm().getAlgorithm());
    }

    @ParameterizedTest
    @ValueSource(strings = { "SHA256WITHRSA>>>DILITHIUM5", "SHA256WITHRSA>>>FALCON-1024",
            "SHA256withECDSA>>>DILITHIUM5" })
    void nestedCertificateChainVerifiesBothSignatures(String caAlg) throws Exception {
        KeyPair caKeys = KeyGenUtils.generateKeyPair(caAlg);
        X509CertificateHolder root = selfSigned(caAlg, caKeys);
        assertTrue(CertificateUtils.isHybridCert(root));
        assertTrue(CertificateUtils.checkCert(root, root), "self-signed " + caAlg + " root");

        X509CertificateHolder leaf = issue(caAlg, caKeys, "SHA256WITHRSA>>>DILITHIUM5");
        assertTrue(CertificateUtils.isHybridCert(leaf));
        assertTrue(CertificateUtils.checkCert(leaf, root), "leaf under " + caAlg);

        String outer = caAlg.substring(0, caAlg.indexOf(">>>"));
        KeyPair caOuter = new KeyPair(((NestedPublicKey) caKeys.getPublic()).getOuterPublicKey(),
                ((NestedPrivateKey) caKeys.getPrivate()).getOuterPrivateKey());
        X509CertificateHolder classicalOnly = issue(outer, caOuter, "SHA256WITHRSA>>>DILITHIUM5");
        assertFalse(checkCertQuietly(classicalOnly, root), "leaf without the alternative signature passed");
    }

    @Test
    void shippedConfigurationsStillWork() throws Exception {
        Properties ca = load("../cert-auth/crypto_config.ini");
        Properties creator = load("../jwt-creator/crypto_config.ini");
        String tlsCaAlg = ca.getProperty("TLS_SIG_ALG").trim();
        String appCaAlg = ca.getProperty("APP_SIG_ALG").trim();
        String creatorTlsAlg = creator.getProperty("TLS_SIG_ALG").trim();
        String jwtAlg = JWTUtils.algToSigAlgName(creator.getProperty("APP_JSON_ID").trim());

        KeyPair tlsCa = KeyGenUtils.generateKeyPair(tlsCaAlg);
        X509CertificateHolder tlsRoot = selfSigned(tlsCaAlg, tlsCa);
        assertTrue(CertificateUtils.checkCert(issue(tlsCaAlg, tlsCa, creatorTlsAlg), tlsRoot), "TLS chain");

        KeyPair appCa = KeyGenUtils.generateKeyPair(appCaAlg);
        X509CertificateHolder appRoot = selfSigned(appCaAlg, appCa);
        assertTrue(CertificateUtils.checkCert(appRoot, appRoot), "app root");
        KeyPair appKeys = KeyGenUtils.generateKeyPair(jwtAlg);
        X509CertificateHolder appLeaf = issue(appCaAlg, appCa, jwtAlg, appKeys);
        assertTrue(CertificateUtils.checkCert(appLeaf, appRoot), "app chain");
        assertEquals(MiscObjectIdentifiers.id_composite_key,
                appLeaf.getSubjectPublicKeyInfo().getAlgorithm().getAlgorithm());

        byte[] sig = sign(jwtAlg, appKeys, DATA);
        assertTrue(verify(appLeaf, jwtAlg, DATA, sig), "JWT composite signature");
    }

    // ---- helpers ----

    static byte[] sign(String alg, KeyPair keys, byte[] data) throws Exception {
        ContentSigner signer = SignatureUtils.getContentSignerBuilder(alg).build(keys.getPrivate());
        try (OutputStream os = signer.getOutputStream()) {
            os.write(data);
        }
        return signer.getSignature();
    }

    static boolean verify(X509CertificateHolder cert, String alg, byte[] data, byte[] sig) throws Exception {
        ContentVerifier v = SignatureUtils.getContentVerifier(cert, alg);
        try (OutputStream os = v.getOutputStream()) {
            os.write(data);
        }
        return v.verify(sig);
    }

    static boolean checkCertQuietly(X509CertificateHolder cert, X509CertificateHolder parent) {
        try {
            return CertificateUtils.checkCert(cert, parent);
        } catch (Exception e) {
            return false;
        }
    }

    static Date notBefore() {
        return new Date(System.currentTimeMillis() - 3_600_000L);
    }

    static Date notAfter() {
        return new Date(System.currentTimeMillis() + 3_600_000L);
    }

    static X509CertificateHolder selfSigned(String alg, KeyPair keys) throws Exception {
        X500Name name = new X500Name("CN=cert-auth");
        return CertificateUtils.signCert(HybridCertificateBuilder.createBuilder(name, BigInteger.ONE, notBefore(),
                notAfter(), name, keys.getPublic()), alg, keys);
    }

    static X509CertificateHolder issue(String caAlg, KeyPair caKeys, String leafAlg) throws Exception {
        return issue(caAlg, caKeys, leafAlg, KeyGenUtils.generateKeyPair(leafAlg));
    }

    /** CSR as jwt-creator builds it, certificate as cert-auth's SignHandler builds it. */
    static X509CertificateHolder issue(String caAlg, KeyPair caKeys, String leafAlg, KeyPair leafKeys)
            throws Exception {
        PKCS10CertificationRequest csr = CertificateUtils.createCertificationRequest(leafAlg, leafKeys,
                new X500Name("CN=jwt-creator"), null);
        X509v3CertificateBuilder builder = new X509v3CertificateBuilder(new X500Name("CN=cert-auth"),
                BigInteger.TWO, notBefore(), notAfter(), csr.getSubject(), csr.getSubjectPublicKeyInfo());
        for (Attribute attr : csr.getAttributes(PKCSObjectIdentifiers.pkcs_9_at_extensionRequest)) {
            for (ASN1Encodable value : attr.getAttributeValues()) {
                Extensions ext = Extensions.getInstance(value);
                for (ASN1ObjectIdentifier oid : ext.getExtensionOIDs())
                    builder.addExtension(ext.getExtension(oid));
            }
        }
        return CertificateUtils.signCert(builder, caAlg, caKeys);
    }

    static Properties load(String path) throws Exception {
        Properties p = new Properties();
        try (FileInputStream in = new FileInputStream(path)) {
            p.load(in);
        }
        return p;
    }
}
