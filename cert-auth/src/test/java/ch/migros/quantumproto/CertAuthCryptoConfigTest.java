package ch.migros.quantumproto;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.FileInputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.Security;
import java.util.Date;
import java.util.Properties;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import ch.migros.quantumproto.hybrid.HybridCertificateBuilder;
import ch.migros.quantumproto.util.CertificateUtils;
import ch.migros.quantumproto.util.KeyGenUtils;

class CertAuthCryptoConfigTest {

    @BeforeAll
    static void setUp() {
        Security.addProvider(new BouncyCastleProvider());
    }

    static Properties shipped() throws Exception {
        Properties p = new Properties();
        try (FileInputStream in = new FileInputStream("crypto_config.ini")) {
            p.load(in);
        }
        return p;
    }

    static Properties shippedWith(String key, String value) throws Exception {
        Properties p = shipped();
        p.setProperty(key, value);
        return p;
    }

    /** The same steps CertAuthApp.create_root_certificate runs at start-up. */
    static X509CertificateHolder root(String sigAlg) throws Exception {
        KeyPair pair = KeyGenUtils.generateKeyPair(sigAlg);
        X500Name name = new X500Name("CN=cert-auth");
        return CertificateUtils.signCert(HybridCertificateBuilder.createBuilder(name, BigInteger.ONE,
                new Date(System.currentTimeMillis() - 86_400_000L), new Date(System.currentTimeMillis() + 86_400_000L),
                name, pair.getPublic()), sigAlg, pair);
    }

    static void assertRefused(Properties p, String setting) {
        IllegalStateException e = assertThrows(IllegalStateException.class, () -> CertAuthApp.checkCryptoConfig(p));
        assertTrue(e.getMessage().contains(setting), e.getMessage());
    }

    @Test
    void shippedConfigStartsAndBuildsHybridRoots() throws Exception {
        Properties p = shipped();
        assertDoesNotThrow(() -> CertAuthApp.checkCryptoConfig(p));
        assertTrue(CertificateUtils.isHybridCert(root(p.getProperty("TLS_SIG_ALG").trim())));
        assertTrue(CertificateUtils.isHybridCert(root(p.getProperty("APP_SIG_ALG").trim())));
    }

    @Test
    void classicalTlsSigAlgIsRefused() throws Exception {
        assertRefused(shippedWith("TLS_SIG_ALG", "SHA256WITHRSA"), "TLS_SIG_ALG");
    }

    @Test
    void classicalAppSigAlgIsRefused() throws Exception {
        assertRefused(shippedWith("APP_SIG_ALG", "SHA256withECDSA"), "APP_SIG_ALG");
    }

    @Test
    void classicalOnlyHybridNotationIsRefused() throws Exception {
        assertRefused(shippedWith("TLS_SIG_ALG", "SHA256WITHRSA>>>SHA256withECDSA"), "TLS_SIG_ALG");
        assertRefused(shippedWith("APP_SIG_ALG", "SHA256WITHRSA||SHA256withECDSA"), "APP_SIG_ALG");
    }

    @Test
    void overrideAllowsClassicalOnly() throws Exception {
        Properties p = shippedWith("TLS_SIG_ALG", "SHA256WITHRSA");
        p.setProperty("ALLOW_CLASSICAL_ONLY", "true");
        assertDoesNotThrow(() -> CertAuthApp.checkCryptoConfig(p));
        assertFalse(CertificateUtils.isHybridCert(root("SHA256WITHRSA")));
    }

    @Test
    void overrideMustBeExactlyTrue() throws Exception {
        for (String value : new String[] { "", "false", "yes", "1" }) {
            Properties p = shippedWith("TLS_SIG_ALG", "SHA256WITHRSA");
            p.setProperty("ALLOW_CLASSICAL_ONLY", value);
            assertRefused(p, "TLS_SIG_ALG");
        }
    }

    @Test
    void missingSettingIsRefused() throws Exception {
        Properties p = shipped();
        p.remove("APP_SIG_ALG");
        assertRefused(p, "APP_SIG_ALG");
    }

    @Test
    void unknownAlgorithmIsRefused() throws Exception {
        assertThrows(UnsupportedOperationException.class,
                () -> CertAuthApp.checkCryptoConfig(shippedWith("TLS_SIG_ALG", "SHA256WITHFOO")));
    }

    @Test
    void quantumSafeOnlyValueIsNotRefused() throws Exception {
        assertDoesNotThrow(() -> CertAuthApp.checkCryptoConfig(shippedWith("APP_SIG_ALG", "DILITHIUM5")));
    }
}
