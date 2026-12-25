package com.v2ray.ang.flydns;

import java.io.BufferedInputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.util.Locale;

/** Local DB-IP country database, indexed by the vetted dial address. */
final class Geo {
    static final String UNKNOWN = "";
    private final String[] names;
    private final Table v4, v6;

    Geo(InputStream source) throws IOException {
        try (DataInputStream in = new DataInputStream(new BufferedInputStream(source))) {
            if (in.readInt() != 0x464d4331) throw new IOException("Invalid country database");
            names = new String[in.readUnsignedByte() + 1];
            names[0] = UNKNOWN;
            for (int i = 1; i < names.length; i++) {
                char a = (char) in.readUnsignedByte(), b = (char) in.readUnsignedByte();
                if (a < 'A' || a > 'Z' || b < 'A' || b > 'Z') throw new IOException("Invalid country code");
                names[i] = new String(new char[] {a, b});
            }
            v4 = new Table(in, 4);
            v6 = new Table(in, 16);
            if (in.read() != -1) throw new IOException("Unexpected country data");
        }
    }

    String lookup(InetAddress address) {
        if (!Candidate.publicAddress(address)) return UNKNOWN;
        byte[] ip = address.getAddress();
        int code = (ip.length == 4 ? v4 : v6).lookup(ip);
        return code < names.length ? names[code] : UNKNOWN;
    }

    static String label(String country) {
        if (UNKNOWN.equals(country)) return "Country unavailable";
        if ("XK".equals(country)) return "Kosovo";
        // Use full English names: NL is the Netherlands and NP is Nepal.
        return new Locale("", country).getDisplayCountry(Locale.ENGLISH);
    }

    private static final class Table {
        final int count, stride, width;
        final byte[] data;
        Table(DataInputStream in, int width) throws IOException {
            this.width = width;
            count = in.readInt();
            stride = width * 2 + 1;
            if (count < 1 || count > 500_000) throw new IOException("Invalid range count");
            data = new byte[count * stride];
            in.readFully(data);
        }
        private int compare(byte[] address, int offset) {
            for (int i = 0; i < width; i++) {
                int comparison = (address[i] & 255) - (data[offset + i] & 255);
                if (comparison != 0) return comparison;
            }
            return 0;
        }
        int lookup(byte[] address) {
            int low = 0, high = count - 1;
            while (low <= high) {
                int mid = (low + high) >>> 1;
                int offset = mid * stride;
                if (compare(address, offset) < 0) high = mid - 1;
                else if (compare(address, offset + width) > 0) low = mid + 1;
                else return data[offset + width * 2] & 255;
            }
            return 0;
        }
    }
}
