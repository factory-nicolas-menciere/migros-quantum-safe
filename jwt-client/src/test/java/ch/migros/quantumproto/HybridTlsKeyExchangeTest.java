package ch.migros.quantumproto;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.Security;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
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
import org.bouncycastle.jsse.BCSSLParameters;
import org.bouncycastle.jsse.BCSSLSocket;
import org.bouncycastle.jsse.provider.BouncyCastleJsseProvider;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;

import ch.migros.quantumproto.hybrid.HybridCertificateBuilder;
import ch.migros.quantumproto.util.CertificateUtils;
import ch.migros.quantumproto.util.KeyGenUtils;

/**
 * Handshakes between jwt-client's and jwt-creator's TLS settings, and between
 * each of them and older or classical-only peers. The negotiated protocol and
 * key exchange group are read from the handshake bytes on the wire by a local
 * relay, independently of the TLS library.
 */
class HybridTlsKeyExchangeTest {
    static final int X25519 = 0x001d;
    static final int X25519MLKEM768 = 0x11ec;

    private static KeyPair caKeys;
    private static X509CertificateHolder caCert;
    private static KeyPair leafKeys;
    private static X509CertificateHolder leafCert;

    @BeforeAll
    static void setUp() throws Exception {
        // Same providers as the jwt-creator and jwt-client main methods
        Security.addProvider(new BouncyCastleProvider());
        Security.addProvider(new BouncyCastleJsseProvider());

        String tlsCaAlg = loadConfig("../cert-auth/crypto_config.ini").getProperty("TLS_SIG_ALG").trim();
        String creatorTlsAlg = loadConfig("../jwt-creator/crypto_config.ini").getProperty("TLS_SIG_ALG").trim();

        X500Name caName = new X500Name("CN=cert-auth");
        caKeys = KeyGenUtils.generateKeyPair(tlsCaAlg);
        caCert = CertificateUtils.signCert(HybridCertificateBuilder.createBuilder(caName, BigInteger.ONE,
                notBefore(), notAfter(), caName, caKeys.getPublic()), tlsCaAlg, caKeys);

        leafKeys = KeyGenUtils.generateKeyPair(creatorTlsAlg);
        PKCS10CertificationRequest csr = CertificateUtils.createCertificationRequest(creatorTlsAlg, leafKeys,
                new X500Name("CN=localhost"), null);
        X509v3CertificateBuilder builder = new X509v3CertificateBuilder(caName, BigInteger.TWO, notBefore(),
                notAfter(), csr.getSubject(), csr.getSubjectPublicKeyInfo());
        for (Attribute attr : csr.getAttributes(PKCSObjectIdentifiers.pkcs_9_at_extensionRequest)) {
            for (ASN1Encodable value : attr.getAttributeValues()) {
                Extensions ext = Extensions.getInstance(value);
                for (ASN1ObjectIdentifier oid : ext.getExtensionOIDs())
                    builder.addExtension(ext.getExtension(oid));
            }
        }
        leafCert = CertificateUtils.signCert(builder, tlsCaAlg, caKeys);
    }

    // ---- the four required combinations ----

    @Test
    void jwtClientAndJwtCreatorNegotiateHybridKeyExchange() throws Exception {
        Handshake h = exchange(JWTCreatorApp.createServerSslContext(leafCert, leafKeys.getPrivate(), caCert),
                InteractionHandler.tlsSocketFactory(caCert));
        String runtime = "hybrid key exchange needs Java 27 or later, running " + Runtime.version() + ": " + h;
        assertEquals("TLSv1.3", h.protocol(), runtime);
        assertEquals(X25519MLKEM768, h.group(), runtime);
        assertFalse(h.helloRetry(), "expected no HelloRetryRequest: " + h);
        // ML-KEM-768 encapsulation key (1184) + X25519 (32); ciphertext (1088) + X25519 (32)
        assertEquals(1216, h.clientShares().get(X25519MLKEM768), h.toString());
        assertEquals(1120, h.serverShareLength(), h.toString());
    }

    @Test
    void previousJwtClientStillConnectsToJwtCreator() throws Exception {
        Handshake h = exchange(JWTCreatorApp.createServerSslContext(leafCert, leafKeys.getPrivate(), caCert),
                legacyClient());
        assertEquals("TLSv1.2", h.protocol(), h.toString());
        assertEquals(X25519, h.group(), h.toString());
    }

    @Test
    void classicalOnlyTls13ClientStillConnectsToJwtCreator() throws Exception {
        Handshake h = exchange(JWTCreatorApp.createServerSslContext(leafCert, leafKeys.getPrivate(), caCert),
                bcClient(s -> {
                    s.setEnabledProtocols(new String[] { "TLSv1.3" });
                    BCSSLParameters p = ((BCSSLSocket) s).getParameters();
                    p.setNamedGroups(new String[] { "x25519", "secp256r1" });
                    ((BCSSLSocket) s).setParameters(p);
                }));
        assertEquals("TLSv1.3", h.protocol(), h.toString());
        assertEquals(X25519, h.group(), h.toString());
    }

    @Test
    void jwtClientStillConnectsToPreviousJwtCreator() throws Exception {
        Handshake h = exchange(legacyServer(), InteractionHandler.tlsSocketFactory(caCert));
        assertEquals("TLSv1.2", h.protocol(), h.toString());
        assertEquals(X25519, h.group(), h.toString());
    }

    // ---- an independent TLS implementation as the classical-only client ----

    @Test
    void openSslClassicalClientsStillConnectToJwtCreator() throws Exception {
        assumeTrue(new File("/usr/bin/openssl").canExecute(), "openssl not installed");
        SSLContext server = JWTCreatorApp.createServerSslContext(leafCert, leafKeys.getPrivate(), caCert);

        Handshake tls12 = openSslHandshake(server, "-tls1_2");
        assertEquals("TLSv1.2", tls12.protocol(), tls12.toString());
        assertEquals(X25519, tls12.group(), tls12.toString());

        Handshake tls13 = openSslHandshake(server, "-tls1_3", "-groups", "X25519");
        assertEquals("TLSv1.3", tls13.protocol(), tls13.toString());
        assertEquals(X25519, tls13.group(), tls13.toString());
    }

    // ---- peers ----

    /** jwt-client's TLS settings before hybrid key exchange (SunJSSE, TLS 1.2). */
    static SSLSocketFactory legacyClient() throws Exception {
        KeyStore ks = KeyStore.getInstance("JKS");
        ks.load(null);
        ks.setCertificateEntry("ca-root", toX509(caCert));
        TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX", BouncyCastleJsseProvider.PROVIDER_NAME);
        tmf.init(ks);
        SSLContext ctx = SSLContext.getInstance("TLSv1.2");
        ctx.init(null, tmf.getTrustManagers(), new SecureRandom());
        return ctx.getSocketFactory();
    }

    /** jwt-creator's TLS settings before hybrid key exchange (SunJSSE, TLS 1.2). */
    static SSLContext legacyServer() throws Exception {
        KeyStore ks = KeyStore.getInstance("JKS");
        ks.load(null);
        char[] password = "test-only".toCharArray();
        ks.setKeyEntry("self-key", leafKeys.getPrivate(), password,
                new X509Certificate[] { toX509(leafCert), toX509(caCert) });
        KeyManagerFactory kmf = KeyManagerFactory.getInstance("PKIX", BouncyCastleJsseProvider.PROVIDER_NAME);
        kmf.init(ks, password);
        TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX", BouncyCastleJsseProvider.PROVIDER_NAME);
        tmf.init(ks);
        SSLContext ctx = SSLContext.getInstance("TLSv1.2");
        ctx.init(kmf.getKeyManagers(), tmf.getTrustManagers(), new SecureRandom());
        return ctx;
    }

    /** A Bouncy Castle JSSE client trusting the CA, with per-socket settings. */
    static SSLSocketFactory bcClient(Consumer<SSLSocket> configure) throws Exception {
        KeyStore ks = KeyStore.getInstance("JKS");
        ks.load(null);
        ks.setCertificateEntry("ca-root", toX509(caCert));
        TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX", BouncyCastleJsseProvider.PROVIDER_NAME);
        tmf.init(ks);
        SSLContext ctx = SSLContext.getInstance("TLS", BouncyCastleJsseProvider.PROVIDER_NAME);
        ctx.init(null, tmf.getTrustManagers(), new SecureRandom());
        SSLSocketFactory d = ctx.getSocketFactory();
        return new SSLSocketFactory() {
            Socket c(Socket s) {
                configure.accept((SSLSocket) s);
                return s;
            }

            public String[] getDefaultCipherSuites() {
                return d.getDefaultCipherSuites();
            }

            public String[] getSupportedCipherSuites() {
                return d.getSupportedCipherSuites();
            }

            public Socket createSocket() throws IOException {
                return c(d.createSocket());
            }

            public Socket createSocket(Socket s, String h, int p, boolean a) throws IOException {
                return c(d.createSocket(s, h, p, a));
            }

            public Socket createSocket(String h, int p) throws IOException {
                return c(d.createSocket(h, p));
            }

            public Socket createSocket(String h, int p, InetAddress l, int lp) throws IOException {
                return c(d.createSocket(h, p, l, lp));
            }

            public Socket createSocket(InetAddress h, int p) throws IOException {
                return c(d.createSocket(h, p));
            }

            public Socket createSocket(InetAddress h, int p, InetAddress l, int lp) throws IOException {
                return c(d.createSocket(h, p, l, lp));
            }
        };
    }

    // ---- exchange through a recording relay ----

    static HttpsServer start(SSLContext serverContext) throws IOException {
        HttpsServer server = HttpsServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(serverContext));
        server.createContext("/jwt-create/", t -> {
            t.getRequestBody().readAllBytes();
            byte[] resp = "ok".getBytes(StandardCharsets.UTF_8);
            t.sendResponseHeaders(200, resp.length);
            try (OutputStream os = t.getResponseBody()) {
                os.write(resp);
            }
        });
        server.start();
        return server;
    }

    static Handshake exchange(SSLContext serverContext, SSLSocketFactory client) throws Exception {
        HttpsServer server = start(serverContext);
        try (Relay relay = new Relay(server.getAddress().getPort())) {
            HttpsURLConnection c = (HttpsURLConnection) new URL(
                    "https://localhost:" + relay.port() + "/jwt-create/").openConnection();
            c.setSSLSocketFactory(client);
            c.setConnectTimeout(5000);
            c.setReadTimeout(20000);
            c.setRequestMethod("POST");
            c.setDoOutput(true);
            try (OutputStream os = c.getOutputStream()) {
                os.write("hello".getBytes(StandardCharsets.UTF_8));
            }
            assertEquals(200, c.getResponseCode());
            try (InputStream is = c.getInputStream()) {
                assertEquals("ok", new String(is.readAllBytes(), StandardCharsets.UTF_8));
            }
            c.disconnect();
            return Handshake.parse(relay.clientBytes(), relay.serverBytes());
        } finally {
            server.stop(0);
        }
    }

    static Handshake openSslHandshake(SSLContext serverContext, String... args) throws Exception {
        HttpsServer server = start(serverContext);
        try (Relay relay = new Relay(server.getAddress().getPort())) {
            List<String> cmd = new ArrayList<>(List.of("/usr/bin/openssl", "s_client", "-connect",
                    "127.0.0.1:" + relay.port(), "-servername", "localhost"));
            cmd.addAll(List.of(args));
            Process p = new ProcessBuilder(cmd).redirectErrorStream(true)
                    .redirectInput(ProcessBuilder.Redirect.from(new File("/dev/null"))).start();
            String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            assertTrue(p.waitFor(30, TimeUnit.SECONDS), "openssl did not finish");
            assertTrue(out.contains("Server certificate"), "openssl handshake failed:\n" + out);
            return Handshake.parse(relay.clientBytes(), relay.serverBytes());
        } finally {
            server.stop(0);
        }
    }

    /** Forwards one TCP connection and keeps the bytes sent in each direction. */
    static final class Relay implements AutoCloseable {
        private static final int LIMIT = 1 << 20;
        private final ServerSocket listener;
        private final ByteArrayOutputStream fromClient = new ByteArrayOutputStream();
        private final ByteArrayOutputStream fromServer = new ByteArrayOutputStream();
        private final List<Socket> sockets = new ArrayList<>();

        Relay(int targetPort) throws IOException {
            listener = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
            Thread acceptor = new Thread(() -> {
                try {
                    Socket client = listener.accept();
                    Socket target = new Socket(InetAddress.getLoopbackAddress(), targetPort);
                    synchronized (sockets) {
                        sockets.add(client);
                        sockets.add(target);
                    }
                    pump(client, target, fromClient);
                    pump(target, client, fromServer);
                } catch (IOException ignored) {
                }
            });
            acceptor.setDaemon(true);
            acceptor.start();
        }

        private static void pump(Socket from, Socket to, ByteArrayOutputStream record) {
            Thread t = new Thread(() -> {
                byte[] buf = new byte[16384];
                try (InputStream in = from.getInputStream()) {
                    OutputStream out = to.getOutputStream();
                    int n;
                    while ((n = in.read(buf)) > 0) {
                        synchronized (record) {
                            if (record.size() < LIMIT)
                                record.write(buf, 0, n);
                        }
                        out.write(buf, 0, n);
                        out.flush();
                    }
                    to.shutdownOutput();
                } catch (IOException ignored) {
                }
            });
            t.setDaemon(true);
            t.start();
        }

        int port() {
            return listener.getLocalPort();
        }

        byte[] clientBytes() {
            synchronized (fromClient) {
                return fromClient.toByteArray();
            }
        }

        byte[] serverBytes() {
            synchronized (fromServer) {
                return fromServer.toByteArray();
            }
        }

        public void close() throws IOException {
            listener.close();
            synchronized (sockets) {
                for (Socket s : sockets)
                    s.close();
            }
        }
    }

    /** Fields of the plaintext handshake messages (RFC 8446 / RFC 5246). */
    record Handshake(String protocol, int group, boolean helloRetry, Map<Integer, Integer> clientShares,
            int serverShareLength) {
        private static final byte[] HRR_RANDOM = hex(
                "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C");

        static Handshake parse(byte[] client, byte[] server) {
            Map<Integer, Integer> clientShares = new LinkedHashMap<>();
            byte[] ch = firstMessage(client, 1);
            int p = 2 + 32;
            p += 1 + u8(ch, p);
            p += 2 + u16(ch, p);
            p += 1 + u8(ch, p);
            int end = p + 2 + u16(ch, p);
            for (p += 2; p < end;) {
                int type = u16(ch, p), len = u16(ch, p + 2);
                if (type == 0x0033) {
                    for (int q = p + 6; q < p + 4 + len;) {
                        clientShares.put(u16(ch, q), u16(ch, q + 2));
                        q += 4 + u16(ch, q + 2);
                    }
                }
                p += 4 + len;
            }

            byte[] sh = firstMessage(server, 2);
            boolean hrr = java.util.Arrays.equals(java.util.Arrays.copyOfRange(sh, 2, 34), HRR_RANDOM);
            p = 2 + 32;
            p += 1 + u8(sh, p);
            p += 2 + 1;
            String protocol = "TLSv1.2";
            int group = -1, shareLen = -1;
            end = p + 2 + u16(sh, p);
            for (p += 2; p < end;) {
                int type = u16(sh, p), len = u16(sh, p + 2);
                if (type == 0x002b && u16(sh, p + 4) == 0x0304)
                    protocol = "TLSv1.3";
                if (type == 0x0033) {
                    group = u16(sh, p + 4);
                    if (len > 2)
                        shareLen = u16(sh, p + 6);
                }
                p += 4 + len;
            }
            if (protocol.equals("TLSv1.2")) {
                byte[] ske = firstMessage(server, 12);
                if (ske != null && u8(ske, 0) == 3)
                    group = u16(ske, 1);
            }
            return new Handshake(protocol, group, hrr, clientShares, shareLen);
        }

        /** Body of the first handshake message of a type, from the leading plaintext records. */
        static byte[] firstMessage(byte[] stream, int msgType) {
            ByteArrayOutputStream hs = new ByteArrayOutputStream();
            for (int p = 0; p + 5 <= stream.length && u8(stream, p) == 22;) {
                int len = u16(stream, p + 3);
                hs.write(stream, p + 5, Math.min(len, stream.length - p - 5));
                p += 5 + len;
            }
            byte[] b = hs.toByteArray();
            for (int p = 0; p + 4 <= b.length;) {
                int len = (u8(b, p + 1) << 16) | u16(b, p + 2);
                if (u8(b, p) == msgType)
                    return java.util.Arrays.copyOfRange(b, p + 4, p + 4 + len);
                p += 4 + len;
            }
            return null;
        }

        static int u8(byte[] b, int p) {
            return b[p] & 0xff;
        }

        static int u16(byte[] b, int p) {
            return (u8(b, p) << 8) | u8(b, p + 1);
        }

        static byte[] hex(String s) {
            byte[] out = new byte[s.length() / 2];
            for (int i = 0; i < out.length; i++)
                out[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
            return out;
        }

        @Override
        public String toString() {
            Map<String, Integer> shares = new LinkedHashMap<>();
            clientShares.forEach((g, l) -> shares.put(name(g), l));
            return "negotiated " + protocol + " with " + name(group) + (helloRetry ? " after HelloRetryRequest" : "")
                    + "; client key shares " + shares + "; server share length " + serverShareLength;
        }

        static String name(int g) {
            switch (g) {
                case 0x001d: return "x25519";
                case 0x0017: return "secp256r1";
                case 0x0018: return "secp384r1";
                case 0x11ec: return "X25519MLKEM768";
                default: return String.format("0x%04x", g);
            }
        }
    }

    // ---- fixtures ----

    static X509Certificate toX509(X509CertificateHolder h) throws Exception {
        return (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(h.getEncoded()));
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
}
