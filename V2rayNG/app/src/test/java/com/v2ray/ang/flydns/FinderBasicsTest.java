package com.v2ray.ang.flydns;

import org.junit.jupiter.api.Test;
import java.io.FileInputStream;
import java.net.InetAddress;
import java.util.List;
import java.util.Map;
import static org.junit.jupiter.api.Assertions.*;

final class FinderBasicsTest {
    private static final String LINK = "vless://00000000-0000-0000-0000-000000000001@vpn.example.com:443?security=tls";
    private static Geo geo() throws Exception { return new Geo(new FileInputStream("src/main/assets/flydns-country.bin")); }
    private static InetAddress ip(String value) throws Exception { return InetAddress.getByName(value); }

    @Test void countriesAreNotInferredFromName() throws Exception {
        Geo geo = geo();
        assertEquals("NP", geo.lookup(ip("27.34.0.1")));
        assertEquals("NL", geo.lookup(ip("185.107.56.1")));
        assertEquals("NL", geo.lookup(ip("2a00:1450:400e::1")));
        assertEquals("Nepal", Geo.label("NP"));
        assertTrue(Geo.label("NL").contains("Netherlands"));
        assertEquals(Geo.UNKNOWN, geo.lookup(ip("127.0.0.1")));
        assertEquals(Geo.UNKNOWN, geo.lookup(ip("192.168.0.1")));
        assertNull(Candidate.parse(LINK + "&allowInsecure=1"));
    }

    @Test void filterDoesNotTryAnotherCountryOrProtocol() throws Exception {
        Candidate c = Candidate.parse(LINK);
        Candidate t = Candidate.parse("trojan://dummy@vpn.example.com:443");
        Geo geo = geo();
        List<Scan.Path> paths = Scan.pathsFor(c, List.of(ip("27.34.0.1"), ip("185.107.56.1"), ip("127.0.0.1"), ip("27.34.0.1")), geo);
        assertEquals(2, paths.size());
        paths.addAll(Scan.pathsFor(t, List.of(ip("185.107.56.1")), geo));
        Scan.Inventory inventory = new Scan.Inventory(paths, 2, 2, 0, List.of());
        assertEquals(List.of("NP"), inventory.order("NP", "VLESS", "", Map.of()).stream().map(p -> p.country).toList());
        assertTrue(inventory.order("NP", "Trojan", "", Map.of()).isEmpty());
        assertEquals(1, inventory.order("NL", "Trojan", "", Map.of()).size());
        assertTrue(inventory.order("US", "", "", Map.of()).isEmpty());
    }

    @Test void automaticUsesIranPriorityAndRecentTiming() {
        assertTrue(RegionOrder.score("TR", Map.of()) < RegionOrder.score("US", Map.of()));
        assertTrue(RegionOrder.score("AL", Map.of()) < RegionOrder.score("US", Map.of()));
        assertTrue(RegionOrder.score("NL", Map.of("NL", 45)) < RegionOrder.score("TR", Map.of()));
        assertEquals(180, RegionOrder.updatedTime(100, 300));
    }
}
