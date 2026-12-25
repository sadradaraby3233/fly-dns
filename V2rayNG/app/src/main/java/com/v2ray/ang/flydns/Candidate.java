package com.v2ray.ang.flydns;

import java.net.InetAddress;
import java.net.URLDecoder;
import java.util.Locale;
import java.util.Set;

final class Candidate {
    static Set<String> set(String... values) { return new java.util.HashSet<>(java.util.Arrays.asList(values)); }
    private static final Set<String> SCHEMES = set("vless", "vmess", "ss", "trojan", "hysteria2", "hy2", "socks", "socks5", "wireguard");
    final String uri, key;

    private Candidate(String uri, String key) {
        this.uri = uri;
        this.key = key;
    }

    static Candidate parse(String line) {
        String uri = line.trim();
        if (uri.startsWith("\ufeff")) uri = uri.substring(1).trim();
        int sep = uri.indexOf("://");
        if (sep <= 0 || uri.length() > 8192 || !SCHEMES.contains(uri.substring(0, sep))) return null;
        int frag = uri.indexOf('#');
        String body = frag < 0 ? uri : uri.substring(0, frag);
        if (body.codePoints().anyMatch(c -> c < 33 || c > 126)) return null;
        try {
            String decoded = URLDecoder.decode(body, "UTF-8").toLowerCase(Locale.ROOT);
            if (decoded.matches(".*[?&](allowinsecure|insecure|skip-cert-verify)=(1|true|yes)([&].*)?")) return null;
        } catch (Exception invalid) { return null; }
        String hint = frag < 0 ? "" : uri.substring(frag + 1);
        if (hint.codePoints().anyMatch(Character::isISOControl)) return null;
        return new Candidate(uri, body);
    }

    String family() {
        switch (key.substring(0, key.indexOf("://"))) {
            case "ss": return "Shadowsocks";
            case "hy2": case "hysteria2": return "Hysteria2";
            case "socks5": case "socks": return "SOCKS";
            case "vless": return "VLESS";
            case "wireguard": return "WireGuard";
            case "vmess": return "VMess";
            default: return "Trojan";
        }
    }

    static boolean publicAddress(InetAddress addr) {
        if (addr.isAnyLocalAddress() || addr.isLoopbackAddress() || addr.isLinkLocalAddress()
                || addr.isSiteLocalAddress() || addr.isMulticastAddress()) return false;
        byte[] a = addr.getAddress();
        int x = a[0] & 255, y = a[1] & 255, z = a[2] & 255;
        if (a.length == 16) return (x & 224) == 32 && !(x == 32 && (y == 2
                || y == 1 && (z < 2 || z == 13 && (a[3] & 255) == 184)) || x == 63 && y == 255);
        return x != 0 && x != 10 && x != 127 && x < 224
                && !(x == 100 && y >= 64 && y <= 127 || x == 169 && y == 254
                || x == 172 && y >= 16 && y <= 31 || x == 192 && (y == 168 || y == 0 && (z == 0 || z == 2) || y == 88 && z == 99)
                || x == 198 && (y == 18 || y == 19 || y == 51 && z == 100) || x == 203 && y == 0 && z == 113);
    }
}
