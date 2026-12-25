package com.v2ray.ang.flydns;

import java.util.Map;
import java.util.Set;

/** An Iran-oriented starting order, refined by observed HTTPS check times on this device. */
final class RegionOrder {
    private static final Set<String> NEAR = Candidate.set("IR", "TR", "AM", "AZ", "GE", "IQ", "TM", "PK", "AF", "AE", "QA", "BH", "KW", "OM", "SA", "JO", "UZ");
    private static final Set<String> REGIONAL = Candidate.set("AL", "BG", "GR", "CY", "RO", "RS", "MK", "ME", "BA", "HR", "XK", "MD", "HU", "IT", "AT", "SI", "SK", "CZ", "UA", "KZ", "IN", "NP", "IL", "LB", "EG");
    private static final Set<String> MID = Candidate.set("NL", "DE", "FR", "GB", "CH", "BE", "PL", "DK", "SE", "NO", "FI", "EE", "LV", "LT", "ES", "PT", "IE", "LU", "RU", "TN", "MA", "BD", "TH", "SG", "MY");

    static int score(String country, Map<String, Integer> observations) {
        if (country.isEmpty()) return 700;
        int guess = NEAR.contains(country) ? 170 : REGIONAL.contains(country) ? 235 : MID.contains(country) ? 315 : 440;
        Integer measured = observations.get(country);
        return measured == null ? guess : (guess + 3 * Math.max(25, Math.min(1500, measured))) / 4;
    }

    static int updatedTime(int previousMs, int currentMs) {
        return previousMs <= 0 ? currentMs : (int) ((3L * previousMs + 2L * currentMs) / 5);
    }
}
