package com.meridian.securechat.core;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.net.URL;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * Enterprise Simulator hub client (PROTOCOL.md): TLS 1.3 with a pinned certificate, Meridian SSO or
 * Corvane SAML 2.0 sign-in, ECDH P-256 session key and AES-GCM envelopes per trust level.
 * Blocking calls: run them off the Android main thread.
 */
public final class HubClient {
    public static final String SSO_COOKIE = "__Host-sso";

    public static final class HubException extends IOException {
        private static final long serialVersionUID = 1L;
        public final int status;

        public HubException(int status, String message) {
            super(message);
            this.status = status;
        }
    }

    private final String host;
    private final int port;
    private final String pin;
    private final SSLSocketFactory factory;
    private final HostnameVerifier verifier;
    private final Map<String, String> cookies = new LinkedHashMap<>();
    private Map<String, Object> session;
    private byte[] secret;

    public HubClient(String host, int port, String pin) throws GeneralSecurityException {
        this.host = host;
        this.port = port;
        this.pin = Crypto.normalizePin(pin);
        SSLContext context = SSLContext.getInstance("TLSv1.3");
        context.init(null, new TrustManager[]{new PinnedTrustManager(this.pin)}, new SecureRandom());
        this.factory = new Tls13Only(context.getSocketFactory());
        // The pin replaces CA and host-name validation: the session is accepted only if the leaf
        // certificate is exactly the pinned one, whatever name or IP address was used to reach it.
        this.verifier = new HostnameVerifier() {
            @Override
            public boolean verify(String hostname, javax.net.ssl.SSLSession sslSession) {
                try {
                    Certificate[] chain = sslSession.getPeerCertificates();
                    return chain.length > 0 && "TLSv1.3".equals(sslSession.getProtocol())
                            && matches(HubClient.this.pin, chain[0].getEncoded());
                } catch (SSLPeerUnverifiedException | GeneralSecurityException e) {
                    return false;
                }
            }
        };
    }

    static boolean matches(String pin, byte[] certificate) throws GeneralSecurityException {
        return MessageDigest.isEqual(pin.getBytes(StandardCharsets.US_ASCII),
                Crypto.sha256Hex(certificate).getBytes(StandardCharsets.US_ASCII));
    }

    // ---------- HTTP ----------

    private static final class Response {
        int status;
        String location;
        byte[] body;

        String text() {
            return new String(body, StandardCharsets.UTF_8);
        }
    }

    private Response request(String method, String path, byte[] body, String contentType, String token)
            throws IOException {
        HttpsURLConnection connection = (HttpsURLConnection) new URL("https", host, port, path).openConnection();
        try {
            connection.setSSLSocketFactory(factory);
            connection.setHostnameVerifier(verifier);
            connection.setInstanceFollowRedirects(false);
            connection.setUseCaches(false);
            connection.setConnectTimeout(10_000);
            connection.setReadTimeout(15_000);
            connection.setRequestMethod(method);
            if (token != null) connection.setRequestProperty("Authorization", "Bearer " + token);
            if (!cookies.isEmpty()) {
                StringBuilder header = new StringBuilder();
                for (Map.Entry<String, String> cookie : cookies.entrySet()) {
                    if (header.length() > 0) header.append("; ");
                    header.append(cookie.getKey()).append('=').append(cookie.getValue());
                }
                connection.setRequestProperty("Cookie", header.toString());
            }
            if (body != null) {
                connection.setDoOutput(true);
                connection.setRequestProperty("Content-Type", contentType);
                connection.setFixedLengthStreamingMode(body.length);
                try (OutputStream out = connection.getOutputStream()) {
                    out.write(body);
                }
            }
            Response response = new Response();
            response.status = connection.getResponseCode();
            response.location = connection.getHeaderField("Location");
            for (Map.Entry<String, List<String>> header : connection.getHeaderFields().entrySet()) {
                if (header.getKey() != null && header.getKey().equalsIgnoreCase("Set-Cookie")) {
                    for (String line : header.getValue()) storeCookie(line);
                }
            }
            InputStream in = response.status >= 400 ? connection.getErrorStream() : connection.getInputStream();
            response.body = in == null ? new byte[0] : readAll(in);
            return response;
        } finally {
            connection.disconnect();
        }
    }

    private void storeCookie(String line) {
        String[] parts = line.split(";");
        int equals = parts[0].indexOf('=');
        if (equals <= 0) return;
        String name = parts[0].substring(0, equals).trim();
        String value = parts[0].substring(equals + 1).trim();
        boolean expired = false;
        for (String part : parts) {
            if (part.trim().equalsIgnoreCase("Max-Age=0")) expired = true;
        }
        if (expired || value.isEmpty()) cookies.remove(name);
        else cookies.put(name, value);
    }

    private static byte[] readAll(InputStream in) throws IOException {
        try (InputStream input = in) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            int read;
            while ((read = input.read(buffer)) != -1) out.write(buffer, 0, read);
            return out.toByteArray();
        }
    }

    private Map<String, Object> json(String method, String path, Object value, String token) throws IOException {
        byte[] body = value == null ? null : Json.write(value).getBytes(StandardCharsets.UTF_8);
        Response response = request(method, path, body, "application/json", token);
        Map<String, Object> result;
        try {
            result = Json.object(Json.parse(response.text()));
        } catch (IllegalArgumentException e) {
            throw new HubException(response.status, "Unexpected reply from the hub (HTTP " + response.status + ")");
        }
        if (response.status != 200) {
            String error = Json.string(result, "error");
            throw new HubException(response.status, error != null ? error : "HTTP " + response.status);
        }
        return result;
    }

    private static byte[] form(String... pairs) throws IOException {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < pairs.length; i += 2) {
            if (out.length() > 0) out.append('&');
            out.append(URLEncoder.encode(pairs[i], "UTF-8")).append('=').append(URLEncoder.encode(pairs[i + 1], "UTF-8"));
        }
        return out.toString().getBytes(StandardCharsets.US_ASCII);
    }

    private static String unescapeHtml(String value) {
        return value.replace("&quot;", "\"").replace("&#x27;", "'").replace("&#39;", "'")
                .replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&");
    }

    /** Path and query of an absolute or relative URL; requests always go to the pinned hub. */
    private static String pathOf(String url) throws IOException {
        return new URL(new URL("https://hub/"), url).getFile();
    }

    // ---------- Sign-in ----------

    /** Meridian SSO with email and password. */
    public Map<String, Object> login(String email, String password) throws IOException, GeneralSecurityException {
        Map<String, Object> credentials = new LinkedHashMap<>();
        credentials.put("email", email.trim().toLowerCase());
        credentials.put("password", password.trim());
        json("POST", "/sso/login", credentials, null);
        return openSession();
    }

    /** Corvane Logistics: the SAML 2.0 SP-initiated flow, driven without a browser. */
    public Map<String, Object> loginPartner(String email, String password) throws IOException, GeneralSecurityException {
        Response start = request("GET", "/saml/login", null, null, null);
        if (start.status != 303 || start.location == null) throw new HubException(start.status, "The hub did not start a SAML sign-in");
        int query = start.location.indexOf("SAMLRequest=");
        if (query < 0) throw new HubException(start.status, "No SAMLRequest in the redirect");
        String samlRequest = URLDecoder.decode(start.location.substring(query + 12).split("&")[0], "UTF-8");
        Response login = request("POST", pathOf(start.location), form("SAMLRequest", samlRequest,
                "email", email.trim().toLowerCase(), "password", password.trim()),
                "application/x-www-form-urlencoded", null);
        if (login.status != 200) throw new HubException(login.status, "Corvane Logistics rejected the email or password");
        String page = login.text();
        Matcher action = Pattern.compile("<form method=\"post\" action=\"([^\"]+)\" data-autopost").matcher(page);
        Matcher response = Pattern.compile("name=\"SAMLResponse\" value=\"([^\"]+)\"").matcher(page);
        if (!action.find() || !response.find()) throw new HubException(login.status, "The identity provider returned no SAML response");
        Response acs = request("POST", pathOf(unescapeHtml(action.group(1))),
                form("SAMLResponse", unescapeHtml(response.group(1))), "application/x-www-form-urlencoded", null);
        if (acs.status != 303 || !cookies.containsKey(SSO_COOKIE)) {
            throw new HubException(acs.status, "The hub rejected the SAML assertion");
        }
        return openSession();
    }

    public Map<String, Object> openSession() throws IOException, GeneralSecurityException {
        KeyPair pair = Crypto.generateKeyPair();
        byte[] clientPublic = Crypto.encodePoint(pair.getPublic());
        Map<String, Object> share = new LinkedHashMap<>();
        share.put("client_key", Base64.getEncoder().encodeToString(clientPublic));
        Map<String, Object> result = json("POST", "/api/session", share, null);
        byte[] serverPublic = Base64.getDecoder().decode(Json.string(result, "server_key"));
        byte[] shared = Crypto.agree(pair.getPrivate(), Crypto.decodePoint(serverPublic));
        secret = Crypto.sessionSecret(shared, Json.string(result, "workspace"), clientPublic, serverPublic);
        java.util.Arrays.fill(shared, (byte) 0);
        session = result;
        return result;
    }

    public void logout() throws IOException {
        if (session == null) return;
        try {
            json("POST", "/sso/logout", new LinkedHashMap<String, Object>(), token());
        } finally {
            session = null;
            secret = null;
        }
    }

    // ---------- Data ----------

    public Map<String, Object> session() {
        return session;
    }

    private String token() {
        return Json.string(session, "token");
    }

    public String workspace() {
        return Json.string(session, "workspace");
    }

    public Map<String, Object> user() {
        return Json.object(session.get("user"));
    }

    public Map<String, Object> person(String email) {
        for (Object item : Json.array(session.get("people"))) {
            Map<String, Object> person = Json.object(item);
            if (email != null && email.equals(person.get("email"))) return person;
        }
        return null;
    }

    public List<Map<String, Object>> chatRoutes() {
        List<Map<String, Object>> routes = new ArrayList<>();
        for (Object item : Json.array(session.get("routes"))) {
            Map<String, Object> route = Json.object(item);
            if (route.get("peer") != null) routes.add(route);
        }
        // Anonymous class rather than a lambda: keeps the bytecode dexable by the plain dx tool too.
        Collections.sort(routes, new java.util.Comparator<Map<String, Object>>() {
            @Override
            public int compare(Map<String, Object> a, Map<String, Object> b) {
                int level = Integer.compare(Json.integer(a, "level"), Json.integer(b, "level"));
                return level != 0 ? level : Json.string(a, "scope").compareTo(Json.string(b, "scope"));
            }
        });
        return routes;
    }

    public List<Object> read(Map<String, Object> route) throws IOException, GeneralSecurityException {
        String scope = Json.string(route, "scope");
        Map<String, Object> result = json("GET", "/api/data/" + scope, null, token());
        byte[] box = Base64.getDecoder().decode(Json.string(result, "box"));
        byte[] plain = Crypto.open(secret, "read", Json.integer(route, "level"), scope, box);
        return Json.array(Json.parse(new String(plain, StandardCharsets.UTF_8)));
    }

    public Map<String, Object> send(Map<String, Object> route, String message, boolean confirmed)
            throws IOException, GeneralSecurityException {
        String scope = Json.string(route, "scope");
        int level = Json.integer(route, "level");
        Map<String, Object> value = new LinkedHashMap<>();
        value.put("id", UUID.randomUUID().toString());
        value.put("message", message);
        value.put("confirmed", confirmed);
        byte[] box = Crypto.seal(secret, "write", level, scope, Json.write(value).getBytes(StandardCharsets.UTF_8), null);
        Map<String, Object> envelope = new LinkedHashMap<>();
        envelope.put("box", Base64.getEncoder().encodeToString(box));
        Map<String, Object> result = json("POST", "/api/data/" + scope, envelope, token());
        byte[] plain = Crypto.open(secret, "ack", level, scope, Base64.getDecoder().decode(Json.string(result, "box")));
        return Json.object(Json.parse(new String(plain, StandardCharsets.UTF_8)));
    }

    // ---------- TLS ----------

    private static final class PinnedTrustManager implements X509TrustManager {
        private final String pin;

        PinnedTrustManager(String pin) {
            this.pin = pin;
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            throw new CertificateException("Client certificates are not accepted");
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            try {
                if (chain == null || chain.length == 0 || !matches(pin, chain[0].getEncoded())) {
                    String actual = chain == null || chain.length == 0 ? "none" : Crypto.sha256Hex(chain[0].getEncoded());
                    throw new CertificateException("The hub certificate does not match the pinned fingerprint (received " + actual + ")");
                }
                chain[0].checkValidity();
            } catch (GeneralSecurityException e) {
                if (e instanceof CertificateException) throw (CertificateException) e;
                throw new CertificateException(e);
            }
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }

    /** Socket factory that enables nothing but TLS 1.3 on every socket. */
    private static final class Tls13Only extends SSLSocketFactory {
        private final SSLSocketFactory delegate;

        Tls13Only(SSLSocketFactory delegate) {
            this.delegate = delegate;
        }

        private Socket only13(Socket socket) {
            if (socket instanceof SSLSocket) ((SSLSocket) socket).setEnabledProtocols(new String[]{"TLSv1.3"});
            return socket;
        }

        @Override public String[] getDefaultCipherSuites() { return delegate.getDefaultCipherSuites(); }
        @Override public String[] getSupportedCipherSuites() { return delegate.getSupportedCipherSuites(); }
        @Override public Socket createSocket(Socket s, String host, int port, boolean autoClose) throws IOException {
            return only13(delegate.createSocket(s, host, port, autoClose));
        }
        @Override public Socket createSocket() throws IOException { return only13(delegate.createSocket()); }
        @Override public Socket createSocket(String host, int port) throws IOException {
            return only13(delegate.createSocket(host, port));
        }
        @Override public Socket createSocket(String host, int port, InetAddress local, int localPort) throws IOException {
            return only13(delegate.createSocket(host, port, local, localPort));
        }
        @Override public Socket createSocket(InetAddress host, int port) throws IOException {
            return only13(delegate.createSocket(host, port));
        }
        @Override public Socket createSocket(InetAddress address, int port, InetAddress local, int localPort) throws IOException {
            return only13(delegate.createSocket(address, port, local, localPort));
        }
    }
}
