package com.v2ray.ang.flydns;
import static com.v2ray.ang.flydns.Candidate.set;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.URLEncoder;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Iterator;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import org.json.JSONArray;
import org.json.JSONObject;

/** Starts one in-process Xray instance with one outbound. The loopback HTTP listener is temporary and authenticated. */
final class RealProbe {
    private static final Object CORE_LOCK = new Object();
    private static final int TIMEOUT_MS = 4250;
    private static final String TARGET = "www.gstatic.com";
    private static final InetAddress LOOP;
    static { try { LOOP = InetAddress.getByAddress(new byte[]{127, 0, 0, 1}); } catch (Exception e) { throw new AssertionError(e); } }
    private static final Set<String> PROTOCOLS = set("vless", "vmess", "shadowsocks", "trojan", "hysteria", "socks", "wireguard");
    private static final Set<String> STREAM = set("network", "security", "tlsSettings", "realitySettings", "rawSettings", "tcpSettings", "grpcSettings", "wsSettings", "httpupgradeSettings", "xhttpSettings", "hysteriaSettings", "finalmask", "finalMask");
    private static final Set<String> TLS = set("serverName", "alpn", "fingerprint", "pinnedPeerCertSha256", "verifyPeerCertByName", "curvePreferences", "echConfigList", "echForceQuery");
    private static final Set<String> REALITY = set("serverName", "fingerprint", "password", "publicKey", "shortId", "spiderX", "mldsa65Verify");
    private static final Set<String> NETWORKS = set("", "raw", "tcp", "ws", "grpc", "httpupgrade", "xhttp", "splithttp", "hysteria");
    private static final ScheduledExecutorService CLOCK = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "find-me-probe-timeout"); t.setDaemon(true); return t;
    });
    interface Backend { String invoke(String request) throws Exception; }
    private final Backend backend;
    private volatile Socket active;
    private volatile boolean cancelled;


    RealProbe(Backend backend) { this.backend = backend; }

    static final class Node {
        final JSONObject config;
        final String address, protocol;
        Node(JSONObject config, String address, String protocol) {
            this.config = config; this.address = address; this.protocol = protocol;
        }
    }
    static final class Check {
        final int ms;
        final String failure;
        Check(int ms, String failure) { this.ms = ms; this.failure = failure; }
        static Check fail(String reason) { return new Check(0, reason); }
        boolean works() { return failure == null; }
    }

    void cancel() { cancelled = true; close(active); }
    private static void close(Socket s) { if (s != null) try { s.close(); } catch (IOException ignored) { } }
    private JSONObject invoke(String method, JSONObject payload) throws Exception {
        JSONObject result = new JSONObject(backend.invoke(new JSONObject().put("apiVersion", 3)
                .put("method", method).put("payload", payload).toString()));
        if (!result.optBoolean("success")) throw new IOException(result.optString("error", "core rejected config"));
        return result.optJSONObject("data");
    }
    private static boolean only(JSONObject obj, Set<String> allowed) {
        if (obj == null) return true;
        Iterator<String> keys = obj.keys();
        while (keys.hasNext()) if (!allowed.contains(keys.next())) return false;
        return true;
    }

    Node convert(Candidate candidate) throws Exception {
        // The release's built-in share-link parser accepts documents too. Candidate permits only individual URI lines.
        JSONObject result = invoke("convertShareLinksToXrayJson", new JSONObject().put("text", coreLink(candidate.key)));
        JSONArray nodes = result.getJSONArray("outbounds");
        if (nodes.length() != 1) throw new IOException("not a single node");
        JSONObject node = nodes.getJSONObject(0);
        String protocol = node.getString("protocol");
        if (!PROTOCOLS.contains(protocol)) throw new IOException("unsupported protocol");
        JSONObject settings = node.getJSONObject("settings");
        if ("wireguard".equals(protocol)) return wireGuard(settings, node);
        if (!only(settings, set("address", "port", "id", "flow", "encryption", "security", "packetEncoding",
                "method", "password", "version", "user", "pass", "level", "ivCheck"))) throw new IOException("unsupported settings");
        String address = settings.getString("address").replaceFirst("^\\[(.*)\\]$", "$1");
        int port = settings.getInt("port");
        if (port < 1 || port > 65535 || !safeHost(address)) throw new IOException("non-public or invalid endpoint");
        JSONObject stream = node.optJSONObject("streamSettings");
        if (stream != null) {
            String network = stream.optString("network", "");
            String security = stream.optString("security", "");
            if (!only(stream, STREAM) || !NETWORKS.contains(network) || !set("", "none", "tls", "reality").contains(security)
                    || !only(stream.optJSONObject("tlsSettings"), TLS) || !only(stream.optJSONObject("realitySettings"), REALITY)) {
                throw new IOException("unsupported transport");
            }
            // The native core otherwise derives these HTTP aliases from the dial address,
            // which has been pinned to the vetted IP. Keep the original endpoint semantics.
            if (!address.contains(":")) {
                if ("none".equals(security) || security.isEmpty()) {
                    if ("ws".equals(network)) defaultSetting(stream, "wsSettings", "host", address);
                    else if ("grpc".equals(network) && !address.matches("[0-9.]+")) defaultSetting(stream, "grpcSettings", "authority", address);
                }
                if ("httpupgrade".equals(network)) defaultSetting(stream, "httpupgradeSettings", "host", address);
            }
            JSONObject xhttp = stream.optJSONObject("xhttpSettings");
            if (xhttp != null && (xhttp.has("extra") || xhttp.has("downloadSettings"))) {
                // These can define additional network destinations. Do not run them from public feeds.
                throw new IOException("unsupported alternate transport settings");
            }
            JSONObject mask = stream.optJSONObject("finalmask");
            if (mask == null) mask = stream.optJSONObject("finalMask");
            if (mask != null) {
                if (!"hysteria".equals(protocol) || !only(mask, set("udp"))) throw new IOException("unsupported mask");
                JSONArray udp = mask.getJSONArray("udp");
                if (udp.length() != 1 || !"salamander".equals(udp.getJSONObject(0).optString("type"))
                        || !only(udp.getJSONObject(0).optJSONObject("settings"), set("password"))) throw new IOException("unsupported mask");
            }
            JSONObject tls = stream.optJSONObject("tlsSettings");
            if ("tls".equals(security)) {
                if (tls == null) { tls = new JSONObject(); stream.put("tlsSettings", tls); }
                // Pin the actual socket to the vetted IP without changing TLS hostname/SNI behavior.
                if (tls.optString("serverName").isEmpty()) tls.put("serverName", address);
            }
        }
        JSONObject config = new JSONObject().put("protocol", protocol).put("settings", settings).put("tag", "candidate");
        if (stream != null) config.put("streamSettings", stream);
        return new Node(config, address, protocol);
    }

    private static Node wireGuard(JSONObject settings, JSONObject node) throws Exception {
        if (node.optJSONObject("streamSettings") != null ||
                !only(settings, set("secretKey", "address", "peers", "mtu", "remoteDNS", "reserved", "port")))
            throw new IOException("unsupported WireGuard configuration");
        JSONArray peers = settings.getJSONArray("peers");
        if (peers.length() != 1) throw new IOException("WireGuard requires one peer");
        JSONObject peer = peers.getJSONObject(0);
        if (!only(peer, set("publicKey", "preSharedKey", "endpoint", "allowedIPs", "keepAlive")))
            throw new IOException("unsupported WireGuard peer setting");
        String endpoint = peer.getString("endpoint");
        int split = endpoint.lastIndexOf(':');
        if (split <= 0) throw new IOException("invalid WireGuard endpoint");
        int port = Integer.parseInt(endpoint.substring(split + 1));
        String address = endpoint.substring(0, split).replaceFirst("^\\[(.*)\\]$", "$1");
        if (port < 1 || port > 65535 || !safeHost(address)) throw new IOException("invalid WireGuard endpoint");
        return new Node(new JSONObject().put("protocol", "wireguard").put("settings", settings).put("tag", "candidate"), address, "wireguard");
    }

    private static void defaultSetting(JSONObject stream, String objKey, String key, String value) throws Exception {
        JSONObject obj = stream.optJSONObject(objKey);
        if (obj == null) { obj = new JSONObject(); stream.put(objKey, obj); }
        if (obj.optString(key).isEmpty()) obj.put(key, value);
    }

    // Translate legacy VMess QR share JSON to the native parser's AEAD URI format.
    // The clipboard still receives the untouched original URI, not this internal conversion.
    static String coreLink(String key) throws Exception {
        if (key.startsWith("socks5://")) return "socks://" + key.substring(9);
        if (!key.startsWith("vmess://") || key.contains("@")) return key;
        String encoded = key.substring(8).replace('-', '+').replace('_', '/');
        JSONObject legacy = new JSONObject(new String(Base64.getDecoder().decode(encoded), StandardCharsets.UTF_8));
        if (legacy.optInt("aid", 0) != 0) throw new IOException("legacy VMess authentication is unsupported");
        if ("true".equalsIgnoreCase(legacy.optString("allowInsecure")) || "1".equals(legacy.optString("allowInsecure")))
            throw new IOException("unsafe certificate setting");
        String host = legacy.getString("add").replaceFirst("^\\[(.*)\\]$", "$1");
        if (!safeHost(host)) throw new IOException("invalid VMess host");
        if (host.contains(":")) host = "[" + host + "]";
        int port = legacy.getInt("port");
        String id = legacy.getString("id");
        if (port < 1 || port > 65535 || !id.matches("(?i)[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}"))
            throw new IOException("invalid VMess credentials");
        String net = legacy.optString("net", "tcp").toLowerCase(Locale.ROOT);
        if (!NETWORKS.contains(net) || net.isEmpty()) throw new IOException("unsupported VMess transport");
        String security = legacy.optString("tls", "").toLowerCase(Locale.ROOT);
        if (!set("", "none", "tls", "reality").contains(security)) throw new IOException("unsupported VMess security");
        StringBuilder uri = new StringBuilder("vmess://").append(id).append('@').append(host).append(':').append(port).append("?type=").append(net);
        append(uri, "security", security.isEmpty() ? "none" : security);
        append(uri, "sni", legacy.optString("sni"));
        append(uri, "alpn", legacy.optString("alpn"));
        append(uri, "fp", legacy.optString("fp"));
        append(uri, "pbk", legacy.optString("pbk"));
        append(uri, "sid", legacy.optString("sid"));
        append(uri, "spx", legacy.optString("spx"));
        append(uri, "encryption", legacy.optString("scy", "auto"));
        if ("grpc".equals(net)) {
            append(uri, "serviceName", legacy.optString("path"));
            append(uri, "authority", legacy.optString("host"));
            if ("multi".equals(legacy.optString("type"))) append(uri, "mode", "multi");
        } else {
            append(uri, "host", legacy.optString("host"));
            append(uri, "path", legacy.optString("path"));
            if ("tcp".equals(net) || "raw".equals(net)) append(uri, "headerType", legacy.optString("type"));
        }
        return uri.toString();
    }
    private static void append(StringBuilder uri, String key, String value) throws Exception {
        if (!value.isEmpty()) uri.append('&').append(key).append('=').append(URLEncoder.encode(value, "UTF-8").replace("+", "%20"));
    }

    private static boolean safeHost(String address) {
        if (address.contains(":")) return address.matches("(?i)[0-9a-f:.]{2,45}");
        String h = address.toLowerCase(Locale.ROOT);
        if (h.endsWith(".")) h = h.substring(0, h.length() - 1);
        if (h.length() > 253 || !h.contains(".") || !h.matches("[a-z0-9.-]+")
                || h.endsWith(".local") || h.endsWith(".localhost") || h.endsWith(".home.arpa")
                || h.endsWith(".internal") || h.endsWith(".test") || h.endsWith(".invalid") || h.endsWith(".onion")) return false;
        if (h.matches("[0-9.]+") && !h.matches("(0|[1-9][0-9]{0,2})(\\.(0|[1-9][0-9]{0,2})){3}")) return false;
        for (String label : h.split("\\.", -1)) if (label.isEmpty() || label.length() > 63 || label.startsWith("-") || label.endsWith("-")) return false;
        return true;
    }

    String pinned(Node node, InetAddress address) throws Exception {
        if (!Candidate.publicAddress(address)) throw new IOException("non-public endpoint");
        return pinnedUnchecked(node, address).toString();
    }
    private JSONObject pinnedUnchecked(Node node, InetAddress address) throws Exception {
        JSONObject outbound = new JSONObject(node.config.toString());
        JSONObject settings = outbound.getJSONObject("settings");
        String ip = address.getHostAddress();
        if ("wireguard".equals(node.protocol)) {
            JSONObject peer = settings.getJSONArray("peers").getJSONObject(0);
            String old = peer.getString("endpoint");
            peer.put("endpoint", (ip.contains(":") ? "[" + ip + "]" : ip) + old.substring(old.lastIndexOf(':')));
        } else settings.put("address", ip);
        return outbound;
    }

    Check check(Node node, InetAddress address) {
        if (!Candidate.publicAddress(address)) return Check.fail("non-public endpoint");
        return checkPinned(node, address);
    }
    // Package-private for controlled interoperability fixtures. Production calls check(), which rejects LAN/loopback.
    Check checkPinned(Node node, InetAddress address) {
        synchronized (CORE_LOCK) {
            boolean started = false;
            int stage = 0;
            try {
                if (cancelled || Thread.currentThread().isInterrupted()) return Check.fail("cancelled");
                int port;
                try (ServerSocket slot = new ServerSocket(0, 1, LOOP)) { port = slot.getLocalPort(); }
                String secret = UUID.randomUUID().toString();
                JSONObject account = new JSONObject().put("user", "flydns").put("pass", secret);
                JSONObject inbound = new JSONObject().put("port", port).put("listen", "127.0.0.1")
                        .put("tag", "probe-in").put("protocol", "http")
                        .put("settings", new JSONObject().put("accounts", new JSONArray().put(account)));
                JSONObject outbound = pinnedUnchecked(node, address);
                JSONObject core = new JSONObject().put("log", new JSONObject().put("loglevel", "none"))
                        .put("inbounds", new JSONArray().put(inbound)).put("outbounds", new JSONArray().put(outbound));
                // No direct outbound or system VPN: the sole valid path to the fixed HTTPS URL is the candidate.
                invoke("runXray", new JSONObject().put("xrayJson", core.toString()));
                started = true;
                stage = 1;
                return checkRunning(port, secret);
            } catch (Exception e) {
                return Check.fail(stage == 0 ? "core rejected config" : "connection failed");
            } finally {
                if (started) try { invoke("stopXray", new JSONObject()); } catch (Exception ignored) { }
            }
        }
    }
    Check checkRunning(int port, String secret) {
        if (cancelled || Thread.currentThread().isInterrupted()) return Check.fail("cancelled");
        try (Socket socket = new Socket(Proxy.NO_PROXY)) {
            int stage = 1;
            long start = System.nanoTime();
            active = socket;
            if (cancelled) return Check.fail("cancelled");
            AtomicBoolean expired = new AtomicBoolean();
            ScheduledFuture<?> timeout = CLOCK.schedule(() -> { expired.set(true); close(socket); }, TIMEOUT_MS, TimeUnit.MILLISECONDS);
            try {
                socket.connect(new InetSocketAddress(LOOP, port), 900);
                socket.setSoTimeout(TIMEOUT_MS);
                String auth = Base64.getEncoder().encodeToString(("flydns:" + secret).getBytes(StandardCharsets.US_ASCII));
                send(socket, "CONNECT " + TARGET + ":443 HTTP/1.1\r\nHost: " + TARGET + ":443\r\nProxy-Authorization: Basic " + auth + "\r\n\r\n");
                int connectStatus = status(socket.getInputStream());
                if (connectStatus != 200) return Check.fail("proxy CONNECT " + connectStatus);
                stage = 2;
                SSLSocketFactory factory = (SSLSocketFactory) SSLSocketFactory.getDefault();
                try (SSLSocket tls = (SSLSocket) factory.createSocket(socket, TARGET, 443, true)) {
                    SSLParameters p = tls.getSSLParameters();
                    p.setEndpointIdentificationAlgorithm("HTTPS");
                    tls.setSSLParameters(p);
                    tls.startHandshake();
                    stage = 3;
                    send(tls, "GET /generate_204 HTTP/1.1\r\nHost: " + TARGET + "\r\nConnection: close\r\nUser-Agent: FlyDNS/1.0\r\n\r\n");
                    int code = status(tls.getInputStream());
                    if (code != 204) return Check.fail("test returned HTTP " + code);
                    if (cancelled) return Check.fail("cancelled");
                    return new Check((int) Math.max(1, TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start)), null);
                }
            } catch (IOException e) {
                if (cancelled) return Check.fail("cancelled");
                if (expired.get() || e instanceof SocketTimeoutException) return Check.fail("timed out");
                String error = String.valueOf(e.getMessage()).toLowerCase(Locale.ROOT);
                if (closedCause(e) || error.contains("broken pipe") || error.contains("closed")
                        || error.contains("eof") || error.contains("reset")) return Check.fail("pipe closed");
                if (e instanceof SSLException || stage == 2) return Check.fail("TLS handshake failed");
                return Check.fail(stage == 1 ? "connection failed" : "request failed");
            } finally { timeout.cancel(false); active = null; }
        } catch (IOException e) { return Check.fail("connection failed"); }
    }

    private static boolean closedCause(Throwable e) {
        for (int i = 0; e != null && i < 8; i++, e = e.getCause()) {
            if (e instanceof EOFException) return true;
        }
        return false;
    }
    private static void send(Socket socket, String value) throws IOException {
        socket.getOutputStream().write(value.getBytes(StandardCharsets.US_ASCII));
        socket.getOutputStream().flush();
    }
    private static int status(InputStream in) throws IOException {
        // Read precisely to end-of-headers. No buffered read beyond CONNECT before TLS starts.
        byte[] marker = {13, 10, 13, 10}; int match = 0;
        ByteArrayOutputStream headers = new ByteArrayOutputStream();
        while (headers.size() < 16384) {
            int c = in.read();
            if (c < 0) throw new EOFException("closed before headers");
            headers.write(c);
            if (c == marker[match]) match++; else match = c == 13 ? 1 : 0;
            if (match == 4) {
                String first = new String(headers.toByteArray(), StandardCharsets.US_ASCII).split("\r\n", 2)[0];
                if (!first.matches("HTTP/1\\.[01] [0-9]{3}( .*)?")) throw new IOException("invalid HTTP response");
                return Integer.parseInt(first.substring(9, 12));
            }
        }
        throw new IOException("response headers too large");
    }
}
