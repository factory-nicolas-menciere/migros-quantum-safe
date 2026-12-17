package ch.migros.quantumproto;

import static org.junit.jupiter.api.Assertions.assertFalse;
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

    /** The same steps JWTCreatorApp.get_signed_certificate runs at start-up. */
    static PKCS10CertificationRequest csr(String sigAlg) throws Exception {
        KeyPair pair = KeyGenUtils.generateKeyPair(sigAlg);
        return CertificateUtils.createCertificationRequest(sigAlg, pair, new X500Name("CN=jwt-creator"), null);
    }

    @Test
    void shippedConfigRequestsHybridKeys() throws Exception {
        Properties p = shipped();
        csr(p.getProperty("TLS_SIG_ALG").trim());
        PKCS10CertificationRequest app = csr(JWTUtils.algToSigAlgName(p.getProperty("APP_JSON_ID").trim()));
        assertTrue(app.getSubjectPublicKeyInfo().getAlgorithm().getAlgorithm()
                .equals(MiscObjectIdentifiers.id_composite_key));
    }

    @Test
    void classicalOnlyConfigRequestsClassicalKeys() throws Exception {
        // Start-up accepts this today: nothing between the config file and these
        // steps checks the values.
        PKCS10CertificationRequest app = csr(JWTUtils.algToSigAlgName("RS256"));
        assertFalse(app.getSubjectPublicKeyInfo().getAlgorithm().getAlgorithm()
                .equals(MiscObjectIdentifiers.id_composite_key));
        csr("SHA256WITHRSA");
    }
}
