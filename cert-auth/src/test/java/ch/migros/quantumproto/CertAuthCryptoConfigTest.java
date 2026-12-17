package ch.migros.quantumproto;

import static org.junit.jupiter.api.Assertions.assertFalse;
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

    /** The same steps CertAuthApp.create_root_certificate runs at start-up. */
    static X509CertificateHolder root(String sigAlg) throws Exception {
        KeyPair pair = KeyGenUtils.generateKeyPair(sigAlg);
        X500Name name = new X500Name("CN=cert-auth");
        return CertificateUtils.signCert(HybridCertificateBuilder.createBuilder(name, BigInteger.ONE,
                new Date(System.currentTimeMillis() - 86_400_000L), new Date(System.currentTimeMillis() + 86_400_000L),
                name, pair.getPublic()), sigAlg, pair);
    }

    @Test
    void shippedConfigBuildsHybridRoots() throws Exception {
        Properties p = shipped();
        assertTrue(CertificateUtils.isHybridCert(root(p.getProperty("TLS_SIG_ALG").trim())));
        assertTrue(CertificateUtils.isHybridCert(root(p.getProperty("APP_SIG_ALG").trim())));
    }

    @Test
    void classicalOnlyConfigBuildsClassicalRoots() throws Exception {
        // Start-up accepts this today: nothing between the config file and these
        // steps checks the values.
        assertFalse(CertificateUtils.isHybridCert(root("SHA256WITHRSA")));
    }
}
