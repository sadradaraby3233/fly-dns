package com.v2ray.ang.flydns;

import android.content.Context;
import android.net.DnsResolver;
import android.os.CancellationSignal;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.Proxy;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorCompletionService;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import javax.net.ssl.HttpsURLConnection;

final class Scan {
    private static final int MAX_FEED = 2_500_000;
    private static final String FEED_PREFIX = "https://raw.githubusercontent.com/";
    interface LoadSink { void update(int fetched, int total, boolean locating); }
    interface TestSink { void update(int tested, String country, String failure); }
    final Context context;
    private final RealProbe probe;
    private final Set<HttpsURLConnection> downloads = ConcurrentHashMap.newKeySet();
    volatile boolean stopped;

    Scan(Context context) {
        this.context = context.getApplicationContext();
        probe = new RealProbe(new XrayBridge(this.context));
    }
    void cancel() {
        stopped = true;
        probe.cancel();
        // The worker interrupts and disconnects downloads off the UI thread.
    }
    private void checkStopped() throws InterruptedException {
        if (stopped || Thread.currentThread().isInterrupted()) throw new InterruptedException();
    }

    static final class Path {
        final Candidate candidate;
        final InetAddress address;
        final String country;
        Path(Candidate c, InetAddress address, String country) {
            candidate = c; this.address = address; this.country = country;
        }
    }
    static final class Source {
        final String url;
        final boolean fetched;
        final Map<String, Integer> listed;
        Source(String url, List<Candidate> links) {
            this.url = url; fetched = links != null;
            Map<String, Integer> counts = new LinkedHashMap<>();
            if (links != null) for (Candidate c : links) counts.merge(c.family(), 1, Integer::sum);
            listed = Collections.unmodifiableMap(counts);
        }
    }
    static final class Inventory {
        final List<Path> paths;
        final List<String> countries;
        final List<Source> sources;
        final int feeds, totalFeeds, dnsNotResolved;
        Inventory(List<Path> paths, int feeds, int total, int dnsNotResolved, List<Source> sources) {
            this.paths = Collections.unmodifiableList(paths);
            this.sources = Collections.unmodifiableList(sources);
            this.feeds = feeds; totalFeeds = total; this.dnsNotResolved = dnsNotResolved;
            Set<String> codes = new HashSet<>();
            for (Path p : paths) if (!p.country.isEmpty()) codes.add(p.country);
            List<String> found = new ArrayList<>(codes);
            found.sort(Comparator.comparing(Geo::label));
            countries = Collections.unmodifiableList(found);
        }
        List<String> countriesFor(String protocol) {

            Set<String> seen = new HashSet<>();
            for (Path path : paths) if (!path.country.isEmpty() && (protocol.isEmpty() ? !"WireGuard".equals(path.candidate.family()) : protocol.equals(path.candidate.family()))) seen.add(path.country);
            List<String> filtered = new ArrayList<>(countries);
            filtered.retainAll(seen);
            return filtered;
        }
        List<Path> order(String selected, String protocol, String previous, Map<String, Integer> times) {
            List<Path> ordered = new ArrayList<>();
            List<Path> deferred = new ArrayList<>();
            for (Path path : paths) {
                if (!selected.isEmpty() && !selected.equals(path.country)) continue;
                if (!protocol.isEmpty() && !protocol.equals(path.candidate.family())) continue;
                if (protocol.isEmpty() && "WireGuard".equals(path.candidate.family())) continue;
                (previous.equals(path.candidate.key) ? deferred : ordered).add(path);
            }
            if (selected.isEmpty()) ordered.sort(Comparator.comparingInt(p -> RegionOrder.score(p.country, times)));
            ordered.addAll(Math.min(16, ordered.size()), deferred);
            return ordered;
        }
    }
    static final class Hit {
        final Candidate candidate;
        final String country, protocol, outbound;
        final int ms;
        Hit(Path path, int ms, String protocol, String outbound) {
            candidate = path.candidate; country = path.country; this.ms = ms; this.protocol = protocol; this.outbound = outbound;
        }
    }
    static final class Result {
        final Hit hit;
        final int checked;
        final boolean problem, cancelled;
        Result(Hit hit, int checked, boolean problem, boolean cancelled) {
            this.hit = hit; this.checked = checked; this.problem = problem; this.cancelled = cancelled;
        }
    }

    Inventory discover(LoadSink sink) throws Exception {
        Geo geo = new Geo(context.getAssets().open("flydns-country.bin"));
        List<String> urls = new ArrayList<>();
        try (BufferedReader br = new BufferedReader(new InputStreamReader(context.getAssets().open("flydns-feeds.txt"), StandardCharsets.UTF_8))) {
            for (String line; (line = br.readLine()) != null;) {
                String url = line.trim();
                if (url.startsWith(FEED_PREFIX)) urls.add(url);
            }
        }
        List<ArrayDeque<Candidate>> queues = new ArrayList<>();
        List<Source> sourceStats = new ArrayList<>();
        int feeds = 0;
        ExecutorService fetchPool = Executors.newFixedThreadPool(11);
        try {
            List<Future<List<Candidate>>> futures = new ArrayList<>();
            for (String url : urls) futures.add(fetchPool.submit(() -> readFeed(url)));
            sink.update(0, urls.size(), false);
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(17);
            for (int i = 0; i < futures.size(); i++) {
                Future<List<Candidate>> future = futures.get(i);
                checkStopped();
                List<Candidate> list;
                try { list = future.get(Math.max(0L, deadline - System.nanoTime()), TimeUnit.NANOSECONDS); }
                catch (TimeoutException expired) { future.cancel(true); list = null; }
                sourceStats.add(new Source(urls.get(i), list));
                if (list == null) continue;
                if (!list.isEmpty()) queues.add(new ArrayDeque<>(list));
                sink.update(++feeds, urls.size(), false);
            }
        } finally {
            fetchPool.shutdownNow();
            downloads.forEach(HttpsURLConnection::disconnect);
        }
        sink.update(feeds, urls.size(), true);
        ExecutorService dnsPool = Executors.newFixedThreadPool(20);
        try {
            ExecutorCompletionService<Resolved> pending = new ExecutorCompletionService<>(dnsPool);
            Map<Candidate, String> addresses = new LinkedHashMap<>();
            Set<String> hosts = new HashSet<>(), seen = new HashSet<>();
            ArrayDeque<ArrayDeque<Candidate>> sources = new ArrayDeque<>(queues);
            Map<String, List<InetAddress>> resolved = new HashMap<>();
            int pendingHosts = 0;
            // De-duplicate in round-robin feed order, which also breaks equal-speed ties.
            while (!sources.isEmpty()) {
                checkStopped();
                ArrayDeque<Candidate> source = sources.removeFirst();
                Candidate c = source.removeFirst();
                if (!source.isEmpty()) sources.addLast(source);
                if (!seen.add(c.key)) continue;
                RealProbe.Node node;
                try { node = probe.convert(c); }
                catch (Exception rejected) { continue; }
                String host = node.address.toLowerCase(java.util.Locale.ROOT);
                addresses.put(c, host);
                if (!hosts.add(host)) continue;
                if (isLiteral(host)) {
                    try { resolved.put(host, Collections.singletonList(InetAddress.getByName(host))); }
                    catch (IOException invalid) { resolved.put(host, Collections.emptyList()); }
                } else {
                    pending.submit(() -> new Resolved(host, resolve(host)));
                    pendingHosts++;
                }
            }
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(22);
            for (int i = 0; i < pendingHosts; i++) {
                checkStopped();
                Future<Resolved> complete = pending.poll(Math.max(0L, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
                if (complete == null) break;
                Resolved r = complete.get();
                resolved.put(r.host, r.addresses);
            }
            List<Path> paths = new ArrayList<>();
            int dnsNotResolved = 0;
            for (String host : hosts) if (!isLiteral(host) && resolved.getOrDefault(host, Collections.emptyList()).isEmpty()) dnsNotResolved++;
            for (Map.Entry<Candidate, String> entry : addresses.entrySet()) {
                checkStopped();
                paths.addAll(pathsFor(entry.getKey(), resolved.getOrDefault(entry.getValue(), Collections.emptyList()), geo));
            }
            return new Inventory(paths, feeds, urls.size(), dnsNotResolved, sourceStats);
        } finally {
            dnsPool.shutdownNow();
        }
    }

    private static boolean isLiteral(String host) { return host.contains(":") || host.matches("[0-9.]+"); }

    static List<Path> pathsFor(Candidate c, List<InetAddress> addresses, Geo geo) {
        List<Path> paths = new ArrayList<>();
        for (InetAddress ip : new LinkedHashSet<>(addresses)) {
            if (Candidate.publicAddress(ip)) paths.add(new Path(c, ip, geo.lookup(ip)));
        }
        return paths;
    }

    private static final class Resolved {
        final String host;
        final List<InetAddress> addresses;
        Resolved(String host, List<InetAddress> addresses) { this.host = host; this.addresses = addresses; }
    }

    Result run(Inventory inventory, String selected, String protocol, String previous, Map<String, Integer> times, TestSink sink) {
        int checked = 0;
        try {
            List<Path> order = inventory.order(selected, protocol, previous, times);
            Map<Candidate, Integer> attempts = new HashMap<>();
            for (Path path : order) {
                checkStopped();
                int already = attempts.getOrDefault(path.candidate, 0);
                if (already >= 2) continue;
                RealProbe.Node node;
                try { node = probe.convert(path.candidate); } catch (Exception rejected) { continue; }
                attempts.put(path.candidate, already + 1);
                sink.update(checked, path.country, null);
                RealProbe.Check check = probe.check(node, path.address);
                checkStopped();
                checked++;
                if (check.works()) return new Result(new Hit(path, check.ms, node.protocol, probe.pinned(node, path.address)), checked, false, false);
                sink.update(checked, path.country, check.failure);
            }
            return new Result(null, checked, false, false);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new Result(null, checked, false, true);
        } catch (Exception | LinkageError e) {
            return new Result(null, checked, !stopped, stopped);
        }
    }
    private List<Candidate> readFeed(String url) {
        if (stopped || Thread.currentThread().isInterrupted()) return null;
        HttpsURLConnection conn = null;
        try {
            conn = (HttpsURLConnection) new URL(url).openConnection(Proxy.NO_PROXY);
            downloads.add(conn);
            if (stopped) return null;
            conn.setConnectTimeout(6500);
            conn.setReadTimeout(5500);
            conn.setInstanceFollowRedirects(false);
            conn.setRequestProperty("Accept", "text/plain,*/*;q=0.5");
            conn.setRequestProperty("User-Agent", "FlyDNS/1.0");
            if (conn.getResponseCode() != 200) return null;
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            try (InputStream data = conn.getInputStream()) {
                byte[] b = new byte[8192];
                for (int len; !stopped && (len = data.read(b)) != -1;) {
                    if (bytes.size() + len > MAX_FEED) return null;
                    bytes.write(b, 0, len);
                }
            }
            if (stopped) return null;
            return decode(bytes.toString("UTF-8"));
        } catch (IOException e) { return null; }
        finally { if (conn != null) { downloads.remove(conn); conn.disconnect(); } }
    }

    static List<Candidate> decode(String body) {
        if (body.startsWith("\ufeff")) body = body.substring(1);
        if (!body.contains("://")) {
            try {
                String b64 = body.replaceAll("\\s", "").replace('-', '+').replace('_', '/');
                body = new String(Base64.getDecoder().decode(b64), StandardCharsets.UTF_8);
            } catch (IllegalArgumentException ex) { return Collections.emptyList(); }
        }
        List<Candidate> list = new ArrayList<>();
        for (String line : body.split("[\\r\\n]+")) {
            Candidate c = Candidate.parse(line);
            if (c != null) list.add(c);
        }
        return list;
    }

    private List<InetAddress> resolve(String address) throws InterruptedException {
        if (address.contains(":") || address.matches("[0-9.]+")) {
            try { return new ArrayList<>(Collections.singletonList(InetAddress.getByName(address))); }
            catch (IOException e) { return new ArrayList<>(); }
        }
        CancellationSignal signal = new CancellationSignal();
        CompletableFuture<List<InetAddress>> result = new CompletableFuture<>();
        try {
            DnsResolver.getInstance().query(null, address, 0, Runnable::run, signal, new DnsResolver.Callback<List<InetAddress>>() {
                @Override public void onAnswer(List<InetAddress> answer, int rcode) { result.complete(answer); }
                @Override public void onError(DnsResolver.DnsException error) { result.complete(Collections.emptyList()); }
            });
            return new ArrayList<>(result.get(2200, TimeUnit.MILLISECONDS));
        } catch (InterruptedException e) { throw e; }
        catch (Exception e) { return new ArrayList<>(); }
        finally { signal.cancel(); }
    }
}
