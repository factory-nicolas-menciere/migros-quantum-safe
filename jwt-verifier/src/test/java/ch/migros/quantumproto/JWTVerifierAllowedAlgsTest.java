package ch.migros.quantumproto;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URL;
import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.sun.net.httpserver.HttpServer;

class JWTVerifierAllowedAlgsTest {

    @BeforeAll
    static void setUp() throws Exception {
        JWTVerifierHybridEnforcementTest.ensureFixture();
    }

    @Test
    void defaultIsTheShippedHybrid() {
        assertEquals(Set.of("RS256||DILI5"), VerifyHandler.parseAllowedAlgs(null));
        assertEquals(Set.of("RS256||DILI5"), VerifyHandler.parseAllowedAlgs("  "));
    }

    @Test
    void listOfHybridsIsAccepted() {
        assertEquals(List.of("RS256||DILI5", "ES256||FAL10"),
                List.copyOf(VerifyHandler.parseAllowedAlgs("RS256||DILI5, ES256||FAL10")));
    }

    @Test
    void nonHybridValuesAreRefused() {
        assertThrows(IllegalArgumentException.class, () -> VerifyHandler.parseAllowedAlgs("RS256"));
        assertThrows(IllegalArgumentException.class, () -> VerifyHandler.parseAllowedAlgs("DILI5"));
        assertThrows(IllegalArgumentException.class, () -> VerifyHandler.parseAllowedAlgs("RS256||DILI5,ES256"));
        assertThrows(IllegalArgumentException.class, () -> VerifyHandler.parseAllowedAlgs(","));
    }

    @Test
    void unknownAlgorithmsAreRefused() {
        assertThrows(UnsupportedOperationException.class, () -> VerifyHandler.parseAllowedAlgs("HS256||DILI5"));
    }

    @Test
    void tokenOutsideAConfiguredListIsRejected() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/jwt-verify/", new VerifyHandler(JWTVerifierHybridEnforcementTest.caCert(),
                VerifyHandler.parseAllowedAlgs("ES256||FAL10")));
        server.start();
        try {
            URL url = new URL("http://127.0.0.1:" + server.getAddress().getPort() + "/jwt-verify/");
            JWTVerifierHybridEnforcementTest.Result r = JWTVerifierHybridEnforcementTest.post(url,
                    JWTVerifierHybridEnforcementTest.shippedToken(), JWTVerifierHybridEnforcementTest.compositeCert());
            assertFalse(r.accepted(), "RS256||DILI5 token accepted although only ES256||FAL10 is configured");
            assertEquals(400, r.status());
        } finally {
            server.stop(0);
        }
    }
}
