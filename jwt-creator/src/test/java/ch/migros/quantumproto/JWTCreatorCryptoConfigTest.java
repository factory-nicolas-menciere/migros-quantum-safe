package ch.migros.quantumproto;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.FileInputStream;
import java.security.KeyPair;
import java.security.Security;
import java.util.Properties;

import org.bouncycastle.asn1.misc.MiscObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import ch.migros.quantumproto.util.CertificateUtils;
import ch.migros.quantumproto.util.JWTUtils;
import ch.migros.quantumproto.util.KeyGenUtils;

class JWTCreatorCryptoConfigTest {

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

    /** The same steps JWTCreatorApp.get_signed_certificate runs at start-up. */
    static PKCS10CertificationRequest csr(String sigAlg) throws Exception {
        KeyPair pair = KeyGenUtils.generateKeyPair(sigAlg);
        return CertificateUtils.createCertificationRequest(sigAlg, pair, new X500Name("CN=jwt-creator"), null);
    }

    static void assertRefused(Properties p, String setting) {
        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> JWTCreatorApp.checkCryptoConfig(p));
        assertTrue(e.getMessage().contains(setting), e.getMessage());
    }

    @Test
    void shippedConfigStartsAndRequestsHybridKeys() throws Exception {
        Properties p = shipped();
        assertDoesNotThrow(() -> JWTCreatorApp.checkCryptoConfig(p));
        csr(p.getProperty("TLS_SIG_ALG").trim());
        PKCS10CertificationRequest app = csr(JWTUtils.algToSigAlgName(p.getProperty("APP_JSON_ID").trim()));
        assertEquals(MiscObjectIdentifiers.id_composite_key,
                app.getSubjectPublicKeyInfo().getAlgorithm().getAlgorithm());
    }

    @Test
    void classicalTlsSigAlgIsRefused() throws Exception {
        assertRefused(shippedWith("TLS_SIG_ALG", "SHA256WITHRSA"), "TLS_SIG_ALG");
    }

    @Test
    void classicalJwtAlgIsRefused() throws Exception {
        assertRefused(shippedWith("APP_JSON_ID", "RS256"), "APP_JSON_ID");
        assertRefused(shippedWith("APP_JSON_ID", "RS256||ES256"), "APP_JSON_ID");
    }

    @Test
    void overrideAllowsClassicalOnly() throws Exception {
        Properties p = shippedWith("APP_JSON_ID", "RS256");
        p.setProperty("ALLOW_CLASSICAL_ONLY", "true");
        assertDoesNotThrow(() -> JWTCreatorApp.checkCryptoConfig(p));
        assertNotEquals(MiscObjectIdentifiers.id_composite_key,
                csr(JWTUtils.algToSigAlgName("RS256")).getSubjectPublicKeyInfo().getAlgorithm().getAlgorithm());
    }

    @Test
    void overrideMustBeExactlyTrue() throws Exception {
        for (String value : new String[] { "", "false", "yes", "1" }) {
            Properties p = shippedWith("APP_JSON_ID", "RS256");
            p.setProperty("ALLOW_CLASSICAL_ONLY", value);
            assertRefused(p, "APP_JSON_ID");
        }
    }

    @Test
    void missingSettingIsRefused() throws Exception {
        Properties p = shipped();
        p.remove("TLS_SIG_ALG");
        assertRefused(p, "TLS_SIG_ALG");
    }

    @Test
    void unknownJwtAlgIsRefused() throws Exception {
        assertThrows(UnsupportedOperationException.class,
                () -> JWTCreatorApp.checkCryptoConfig(shippedWith("APP_JSON_ID", "HS256")));
    }
}
