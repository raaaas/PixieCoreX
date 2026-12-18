package ma.pixiedust.app.core;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.DhcpInfo;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.MacAddress;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.RouteInfo;
import android.net.wifi.WifiConfiguration;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.net.wifi.WifiNetworkSpecifier;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;

import java.io.BufferedReader;
import java.io.FileReader;
import java.io.IOException;
import java.net.ConnectException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

/** Joins the selected Wi-Fi with the phone radio and discovers LAN hosts and open TCP ports. */
public final class LanScanner {

    public interface Listener {
        void onProgress(String message);

        void onFinished(List<Device> devices, String ip, String gateway, String subnet);

        void onError(String message);
    }

    public static final class Device {
        public String ip = "";
        public String mac = "";
        public String hostname = "";
        public final List<Integer> ports = new ArrayList<>();
    }

    public static final class ScanSummary {
        public final List<Device> devices;
        public final String ip;
        public final String gateway;
        public final String subnet;

        ScanSummary(List<Device> devices, String ip, String gateway, String subnet) {
            this.devices = devices;
            this.ip = ip;
            this.gateway = gateway;
            this.subnet = subnet;
        }
    }

    private static final int[] STAGE1_PORTS = {80, 443, 445, 22};
    private static final int[] STAGE2_PORTS = {
            21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 554, 631, 1883,
            3306, 3389, 5000, 5357, 5555, 5900, 8008, 8009, 8080, 8443, 8888,
            9100, 62078
    };
    private static final Pattern MAC_PATTERN = Pattern.compile(
            "^[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}$");

    private final Context context;
    private final Handler main = new Handler(Looper.getMainLooper());
    private volatile boolean cancelled;
    private volatile Thread worker;
    private volatile ExecutorService pool;
    private volatile ConnectivityManager.NetworkCallback networkCallback;
    private volatile Listener listener;
    private volatile String ssid = "";
    private volatile String bssid = "";
    private volatile String password = "";
    private volatile boolean openNetwork;
    private volatile boolean wpa3;
    private volatile boolean transition;

    public LanScanner(Context context) {
        this.context = context.getApplicationContext();
    }

    public void cancel() {
        cancelled = true;
        ExecutorService currentPool = pool;
        if (currentPool != null) {
            currentPool.shutdownNow();
        }
        Thread currentWorker = worker;
        if (currentWorker != null) {
            currentWorker.interrupt();
        }
        unregisterNetworkCallback();
    }

    public void scan(String ssid, String bssid, String password, boolean open,
                     boolean wpa3, boolean transition, Listener listener) {
        this.ssid = ssid == null ? "" : ssid;
        this.bssid = bssid == null ? "" : bssid;
        this.password = password == null ? "" : password;
        this.openNetwork = open;
        this.wpa3 = wpa3;
        this.transition = transition;
        this.listener = listener;
        this.cancelled = false;
        this.worker = null;
        this.pool = null;
        if (this.ssid.isEmpty()) {
            notifyError("This network has no SSID to join.");
            return;
        }
        if (!open && this.password.isEmpty()) {
            notifyError("A password is required for this network.");
            return;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            connectModern();
        } else {
            startWorker(this::runLegacy);
        }
    }

    private void connectModern() {
        ModernWifi.request(this);
    }

    /** API 29+ only: kept separate so older Android releases never load these types. */
    private static final class ModernWifi {
        static void request(LanScanner scanner) {
            ConnectivityManager cm = (ConnectivityManager) scanner.context
                    .getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) {
                scanner.notifyError("Network service unavailable.");
                return;
            }
            try {
                WifiNetworkSpecifier.Builder builder = new WifiNetworkSpecifier.Builder()
                        .setSsid(scanner.ssid);
                if (isValidMac(scanner.bssid)) {
                    builder.setBssid(MacAddress.fromString(scanner.bssid.toLowerCase(Locale.US)));
                }
                if (!scanner.openNetwork) {
                    if (scanner.wpa3 && !scanner.transition) {
                        builder.setWpa3Passphrase(scanner.password);
                    } else {
                        builder.setWpa2Passphrase(scanner.password);
                    }
                }
                NetworkRequest request = new NetworkRequest.Builder()
                        .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                        .setNetworkSpecifier(builder.build())
                        .build();
                ConnectivityManager.NetworkCallback callback = new ConnectivityManager.NetworkCallback() {
                    private boolean started;

                    @Override
                    public void onAvailable(Network network) {
                        if (scanner.cancelled || started) {
                            return;
                        }
                        started = true;
                        scanner.notifyProgress("Connected. Waiting for IP address\u2026");
                        scanner.startWorker(() -> scanner.runModern(network));
                    }

                    @Override
                    public void onUnavailable() {
                        if (!scanner.cancelled) {
                            scanner.unregisterNetworkCallback();
                            scanner.notifyError("Could not connect to network (wrong password or out of range).");
                        }
                    }

                    @Override
                    public void onLost(Network network) {
                        // Releasing the request at the end also triggers onLost; ignore it.
                    }
                };
                scanner.networkCallback = callback;
                cm.requestNetwork(request, callback, 30000);
            } catch (SecurityException e) {
                scanner.networkCallback = null;
                scanner.notifyError("Wi-Fi permission denied.");
            } catch (IllegalArgumentException e) {
                scanner.networkCallback = null;
                scanner.notifyError("Invalid Wi-Fi details: " + message(e));
            } catch (Exception e) {
                scanner.networkCallback = null;
                scanner.notifyError("Could not request Wi-Fi connection: " + message(e));
            }
        }
    }

    private void runModern(Network network) {
        ConnectivityManager cm = (ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);
        if (cm == null) {
            fail("Network service unavailable.");
            return;
        }
        String[] config = waitForIpv4(cm, network);
        if (cancelled) {
            unregisterNetworkCallback();
            return;
        }
        if (config == null) {
            fail("Connected, but the network did not provide an IPv4 address.");
            return;
        }
        try {
            ScanSummary summary = performScan(network, config[0], Integer.parseInt(config[1]), config[2]);
            if (cancelled) {
                unregisterNetworkCallback();
                return;
            }
            unregisterNetworkCallback();
            notifyFinished(summary);
        } catch (Exception e) {
            if (!cancelled) {
                fail("LAN scan failed: " + message(e));
            } else {
                unregisterNetworkCallback();
            }
        }
    }

    private String[] waitForIpv4(ConnectivityManager cm, Network network) {
        long deadline = System.currentTimeMillis() + 12000L;
        while (!cancelled && System.currentTimeMillis() < deadline) {
            try {
                LinkProperties lp = cm.getLinkProperties(network);
                if (lp != null) {
                    String ip = null;
                    int prefix = 24;
                    for (LinkAddress address : lp.getLinkAddresses()) {
                        if (address.getAddress() instanceof Inet4Address
                                && !address.getAddress().isLoopbackAddress()) {
                            ip = address.getAddress().getHostAddress();
                            prefix = address.getPrefixLength();
                            break;
                        }
                    }
                    if (ip != null) {
                        String gateway = "";
                        for (RouteInfo route : lp.getRoutes()) {
                            if (route.isDefaultRoute()
                                    && route.getGateway() instanceof Inet4Address) {
                                gateway = route.getGateway().getHostAddress();
                                break;
                            }
                        }
                        return new String[]{ip, String.valueOf(prefix), gateway};
                    }
                }
            } catch (Exception ignored) {
                // Link properties may not be populated yet.
            }
            sleepQuietly(150);
        }
        return null;
    }

    private void runLegacy() {
        WifiManager wm;
        try {
            wm = (WifiManager) context.getApplicationContext().getSystemService(Context.WIFI_SERVICE);
        } catch (Exception e) {
            fail("Phone Wi-Fi service unavailable.");
            return;
        }
        if (wm == null) {
            fail("Phone Wi-Fi service unavailable.");
            return;
        }
        if (!wm.isWifiEnabled()) {
            fail("Phone Wi-Fi is disabled. Turn it on to scan the network.");
            return;
        }
        int oldNetworkId = -1;
        String currentSsid = "";
        try {
            WifiInfo current = wm.getConnectionInfo();
            if (current != null) {
                oldNetworkId = current.getNetworkId();
                currentSsid = unquote(current.getSSID());
            }
        } catch (Exception ignored) {
            // best effort
        }
        int addedNetworkId = -1;
        int targetNetworkId = -1;
        boolean connectedAlready = currentSsid.equals(ssid) && hasIp(wm);
        try {
            if (connectedAlready) {
                WifiInfo current = wm.getConnectionInfo();
                targetNetworkId = current == null ? -1 : current.getNetworkId();
            } else {
                WifiConfiguration config = new WifiConfiguration();
                config.SSID = quote(ssid);
                if (isValidMac(bssid)) {
                    config.BSSID = bssid.toLowerCase(Locale.US);
                }
                config.allowedKeyManagement.clear();
                if (openNetwork) {
                    config.allowedKeyManagement.set(WifiConfiguration.KeyMgmt.NONE);
                } else {
                    config.allowedKeyManagement.set(WifiConfiguration.KeyMgmt.WPA_PSK);
                    config.preSharedKey = quote(password);
                }
                WifiConfiguration existing = null;
                List<WifiConfiguration> configured = wm.getConfiguredNetworks();
                if (configured != null) {
                    for (WifiConfiguration candidate : configured) {
                        if (!quote(ssid).equals(candidate.SSID)) {
                            continue;
                        }
                        if (config.BSSID != null && candidate.BSSID != null
                                && !config.BSSID.equalsIgnoreCase(candidate.BSSID)) {
                            continue;
                        }
                        existing = candidate;
                        break;
                    }
                }
                int netId;
                if (existing != null) {
                    config.networkId = existing.networkId;
                    netId = wm.updateNetwork(config);
                    if (netId == -1) {
                        netId = existing.networkId;
                    }
                } else {
                    netId = wm.addNetwork(config);
                    addedNetworkId = netId;
                }
                if (netId == -1) {
                    fail("Could not configure phone Wi-Fi for this network.");
                    return;
                }
                targetNetworkId = netId;
                wm.disconnect();
                wm.enableNetwork(netId, true);
                wm.reconnect();
                notifyProgress("Connecting to Wi-Fi\u2026");
                long deadline = System.currentTimeMillis() + 25000L;
                boolean connected = false;
                while (!cancelled && System.currentTimeMillis() < deadline) {
                    try {
                        WifiInfo info = wm.getConnectionInfo();
                        if (info != null && info.getNetworkId() == netId
                                && info.getIpAddress() != 0) {
                            connected = true;
                            break;
                        }
                    } catch (Exception ignored) {
                        // keep polling
                    }
                    if (Thread.currentThread().isInterrupted()) {
                        break;
                    }
                    sleepQuietly(300);
                }
                if (cancelled) {
                    restoreLegacy(wm, oldNetworkId, addedNetworkId, targetNetworkId);
                    return;
                }
                if (!connected) {
                    restoreLegacy(wm, oldNetworkId, addedNetworkId, targetNetworkId);
                    fail("Could not connect to network (wrong password or out of range).");
                    return;
                }
            }
            DhcpInfo dhcp = wm.getDhcpInfo();
            if (dhcp == null || dhcp.ipAddress == 0) {
                restoreLegacy(wm, oldNetworkId, addedNetworkId, targetNetworkId);
                fail("Connected, but no IPv4 address was received.");
                return;
            }
            String ip = dhcpToIp(dhcp.ipAddress);
            String gateway = dhcp.gateway == 0 ? "" : dhcpToIp(dhcp.gateway);
            int mask = ipToInt(dhcpToIp(dhcp.netmask));
            int prefix = Integer.bitCount(mask);
            if (prefix <= 0 || prefix > 32) {
                prefix = 24;
            }
            try {
                ScanSummary summary = performScan(null, ip, prefix, gateway);
                restoreLegacy(wm, oldNetworkId, addedNetworkId, targetNetworkId);
                if (!cancelled) {
                    notifyFinished(summary);
                }
            } catch (Exception e) {
                restoreLegacy(wm, oldNetworkId, addedNetworkId, targetNetworkId);
                if (!cancelled) {
                    fail("LAN scan failed: " + message(e));
                }
            }
        } catch (SecurityException e) {
            restoreLegacy(wm, oldNetworkId, addedNetworkId, targetNetworkId);
            fail("Wi-Fi permission denied.");
        } catch (Exception e) {
            restoreLegacy(wm, oldNetworkId, addedNetworkId, targetNetworkId);
            fail("Wi-Fi connection failed: " + message(e));
        }
    }

    @SuppressWarnings("deprecation")
    private void restoreLegacy(WifiManager wm, int oldNetworkId, int addedNetworkId,
                               int targetNetworkId) {
        try {
            if (addedNetworkId >= 0) {
                wm.disableNetwork(addedNetworkId);
                wm.removeNetwork(addedNetworkId);
            }
            if (oldNetworkId >= 0 && oldNetworkId != targetNetworkId) {
                wm.enableNetwork(oldNetworkId, true);
                wm.reconnect();
            }
        } catch (Exception ignored) {
            // best effort restore
        }
    }

    private boolean hasIp(WifiManager wm) {
        try {
            WifiInfo info = wm.getConnectionInfo();
            return info != null && info.getIpAddress() != 0;
        } catch (Exception e) {
            return false;
        }
    }

    private ScanSummary performScan(Network network, String ip, int prefix, String gateway)
            throws Exception {
        String subnet = networkCidr(ip, prefix);
        List<String> hosts = buildHosts(ip, prefix, gateway);
        notifyProgress("Scanning " + subnet + " (" + hosts.size() + " hosts)\u2026");
        final Map<String, Device> found = new ConcurrentHashMap<>();
        int threads = Math.max(8, Math.min(48, hosts.size()));
        ExecutorService executor = Executors.newFixedThreadPool(threads, r -> {
            Thread thread = new Thread(r, "lan-probe");
            thread.setDaemon(true);
            return thread;
        });
        pool = executor;
        for (String host : hosts) {
            if (cancelled) {
                break;
            }
            executor.execute(() -> probeHost(host, network, found));
        }
        executor.shutdown();
        while (!executor.awaitTermination(200, TimeUnit.MILLISECONDS)) {
            if (cancelled) {
                executor.shutdownNow();
                break;
            }
        }
        if (cancelled) {
            throw new InterruptedException("cancelled");
        }
        mergeArp(found, ip, prefix);
        notifyProgress("Resolving device names\u2026");
        ExecutorService dns = Executors.newFixedThreadPool(12, r -> {
            Thread thread = new Thread(r, "lan-dns");
            thread.setDaemon(true);
            return thread;
        });
        List<Future<?>> futures = new ArrayList<>();
        for (Device device : found.values()) {
            futures.add(dns.submit(() -> {
                if (cancelled) {
                    return;
                }
                String name = reverseLookup(device.ip);
                if (!name.isEmpty()) {
                    device.hostname = name;
                }
            }));
        }
        dns.shutdown();
        long dnsDeadline = System.currentTimeMillis() + 2500L;
        for (Future<?> future : futures) {
            long wait = Math.max(10L, dnsDeadline - System.currentTimeMillis());
            try {
                future.get(Math.min(wait, 600L), TimeUnit.MILLISECONDS);
            } catch (Exception ignored) {
                future.cancel(true);
            }
        }
        dns.shutdownNow();
        List<Device> devices = new ArrayList<>(found.values());
        Collections.sort(devices, (a, b) -> Long.compare(ipToLong(a.ip), ipToLong(b.ip)));
        return new ScanSummary(devices, ip, gateway, subnet);
    }

    private void probeHost(String host, Network network, Map<String, Device> found) {
        if (cancelled) {
            return;
        }
        Device device = new Device();
        device.ip = host;
        boolean alive = false;
        for (int port : STAGE1_PORTS) {
            if (cancelled) {
                return;
            }
            ProbeResult result = probe(host, port, network, 220);
            if (result == ProbeResult.OPEN) {
                alive = true;
                device.ports.add(port);
                break;
            }
            if (result == ProbeResult.REFUSED) {
                alive = true;
                break;
            }
        }
        if (!alive || cancelled) {
            return;
        }
        for (int port : STAGE2_PORTS) {
            if (cancelled) {
                return;
            }
            if (device.ports.contains(port)) {
                continue;
            }
            if (probe(host, port, network, 180) == ProbeResult.OPEN) {
                device.ports.add(port);
            }
        }
        Collections.sort(device.ports);
        found.put(host, device);
    }

    private enum ProbeResult { OPEN, REFUSED, TIMEOUT }

    private ProbeResult probe(String host, int port, Network network, int timeoutMs) {
        Socket socket = new Socket();
        try {
            if (network != null) {
                network.bindSocket(socket);
            }
            socket.connect(new InetSocketAddress(host, port), timeoutMs);
            return ProbeResult.OPEN;
        } catch (ConnectException e) {
            if (isRefused(e)) {
                return ProbeResult.REFUSED;
            }
            return ProbeResult.TIMEOUT;
        } catch (SocketTimeoutException e) {
            return ProbeResult.TIMEOUT;
        } catch (IOException e) {
            return isRefused(e) ? ProbeResult.REFUSED : ProbeResult.TIMEOUT;
        } catch (Exception e) {
            return ProbeResult.TIMEOUT;
        } finally {
            try {
                socket.close();
            } catch (Exception ignored) {
                // nothing to close
            }
        }
    }

    private static boolean isRefused(Exception e) {
        String text = e.getMessage();
        if (text == null) {
            return false;
        }
        String lower = text.toLowerCase(Locale.US);
        return lower.contains("refused") || lower.contains("econnrefused");
    }

    private void mergeArp(Map<String, Device> found, String selfIp, int prefix) {
        int base = ipToInt(selfIp);
        int mask = prefixMask(prefix);
        try (BufferedReader reader = new BufferedReader(new FileReader("/proc/net/arp"))) {
            String line;
            boolean header = true;
            while ((line = reader.readLine()) != null) {
                if (header) {
                    header = false;
                    continue;
                }
                String[] parts = line.trim().split("\\s+");
                if (parts.length < 4) {
                    continue;
                }
                String ip = parts[0];
                String flags = parts[2].toLowerCase(Locale.US);
                String mac = parts[3].toLowerCase(Locale.US);
                if (!"0x2".equals(flags) || !isValidMac(mac)
                        || "00:00:00:00:00:00".equals(mac)) {
                    continue;
                }
                if ((ipToInt(ip) & mask) != (base & mask) || ip.equals(selfIp)) {
                    continue;
                }
                Device device = found.get(ip);
                if (device == null) {
                    device = new Device();
                    device.ip = ip;
                    found.put(ip, device);
                }
                device.mac = mac;
            }
        } catch (Exception ignored) {
            // /proc/net/arp may be unreadable on newer Android releases.
        }
    }

    private static String reverseLookup(String ip) {
        try {
            InetAddress address = InetAddress.getByName(ip);
            String name = address.getCanonicalHostName();
            if (name == null || name.equals(ip) || name.endsWith(".in-addr.arpa")) {
                return "";
            }
            return name;
        } catch (Exception e) {
            return "";
        }
    }

    private static List<String> buildHosts(String ip, int prefix, String gateway) {
        List<String> hosts = new ArrayList<>();
        int prefixUse = (prefix >= 24 && prefix <= 30) ? prefix : 24;
        int mask = prefixMask(prefixUse);
        int base = ipToInt(ip) & mask;
        long broadcast = ((base | ~mask) & 0xFFFFFFFFL);
        long start = (base & 0xFFFFFFFFL) + 1L;
        if (!gateway.isEmpty() && !gateway.equals(ip)) {
            hosts.add(gateway);
        }
        for (long h = start; h < broadcast; h++) {
            String host = ipToString((int) h);
            if (!host.equals(ip) && !hosts.contains(host)) {
                hosts.add(host);
            }
        }
        return hosts;
    }

    private static int prefixMask(int prefix) {
        if (prefix <= 0) {
            return 0;
        }
        if (prefix >= 32) {
            return 0xFFFFFFFF;
        }
        return 0xFFFFFFFF << (32 - prefix);
    }

    private static String networkCidr(String ip, int prefix) {
        int prefixUse = (prefix >= 24 && prefix <= 30) ? prefix : 24;
        int base = ipToInt(ip) & prefixMask(prefixUse);
        return ipToString(base) + "/" + prefixUse;
    }

    private static int ipToInt(String ip) {
        try {
            String[] parts = ip.split("\\.");
            if (parts.length != 4) {
                return 0;
            }
            int a = Integer.parseInt(parts[0]) & 0xFF;
            int b = Integer.parseInt(parts[1]) & 0xFF;
            int c = Integer.parseInt(parts[2]) & 0xFF;
            int d = Integer.parseInt(parts[3]) & 0xFF;
            return (a << 24) | (b << 16) | (c << 8) | d;
        } catch (Exception e) {
            return 0;
        }
    }

    private static long ipToLong(String ip) {
        return ipToInt(ip) & 0xFFFFFFFFL;
    }

    private static String ipToString(int value) {
        return ((value >>> 24) & 0xFF) + "." + ((value >>> 16) & 0xFF) + "."
                + ((value >>> 8) & 0xFF) + "." + (value & 0xFF);
    }

    private static String dhcpToIp(int value) {
        return (value & 0xFF) + "." + ((value >>> 8) & 0xFF) + "."
                + ((value >>> 16) & 0xFF) + "." + ((value >>> 24) & 0xFF);
    }

    private static boolean isValidMac(String mac) {
        return mac != null && MAC_PATTERN.matcher(mac.trim()).matches();
    }

    private static String quote(String value) {
        String escaped = value.replace("\\", "\\\\").replace("\"", "\\\"");
        return "\"" + escaped + "\"";
    }

    private static String unquote(String value) {
        if (value == null) {
            return "";
        }
        String result = value.trim();
        if (result.length() >= 2 && result.startsWith("\"") && result.endsWith("\"")) {
            result = result.substring(1, result.length() - 1);
        }
        return result;
    }

    private void startWorker(Runnable runnable) {
        Thread thread = new Thread(() -> {
            try {
                runnable.run();
            } catch (Throwable e) {
                if (!cancelled) {
                    fail("LAN scan failed: " + message(e));
                }
            }
        }, "lan-scan");
        worker = thread;
        thread.setDaemon(true);
        thread.start();
    }

    private void unregisterNetworkCallback() {
        ConnectivityManager cm = (ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);
        final ConnectivityManager.NetworkCallback callback = networkCallback;
        networkCallback = null;
        if (cm == null || callback == null) {
            return;
        }
        main.post(() -> {
            try {
                cm.unregisterNetworkCallback(callback);
            } catch (Exception ignored) {
                // already released
            }
        });
    }

    private void fail(String message) {
        unregisterNetworkCallback();
        notifyError(message);
    }

    private void notifyProgress(String message) {
        Listener current = listener;
        if (current != null && !cancelled) {
            current.onProgress(message);
        }
    }

    private void notifyFinished(ScanSummary summary) {
        Listener current = listener;
        if (current != null && !cancelled) {
            current.onFinished(summary.devices, summary.ip, summary.gateway, summary.subnet);
        }
    }

    private void notifyError(String message) {
        Listener current = listener;
        if (current != null) {
            current.onError(message);
        }
    }

    private static void sleepQuietly(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static String message(Throwable throwable) {
        String text = throwable.getMessage();
        return text == null || text.isEmpty() ? throwable.getClass().getSimpleName() : text;
    }
}
