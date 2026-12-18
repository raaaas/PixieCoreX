package ma.pixiedust.app.ui;

import android.Manifest;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.location.Location;
import android.location.LocationListener;
import android.location.LocationManager;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.view.Gravity;
import android.view.WindowManager;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.appcompat.app.AppCompatActivity;

import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import ma.pixiedust.app.PixieApp;
import ma.pixiedust.app.R;
import ma.pixiedust.app.core.LocationMath;
import ma.pixiedust.app.core.PixieError;
import ma.pixiedust.app.core.Repo;
import ma.pixiedust.app.core.WalkData;
import ma.pixiedust.app.core.WalkStore;
import ma.pixiedust.app.databinding.ActivityWalkBinding;

/** Fast GPS-tagged walk scan with AP/client estimates on an OpenStreetMap view. */
public class WalkActivity extends AppCompatActivity implements Repo.Listener {

    private ActivityWalkBinding b;
    private Repo repo;
    private WalkStore store;
    private LocationManager locationManager;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService io = Executors.newSingleThreadExecutor(r -> {
        Thread thread = new Thread(r, "walk-io");
        thread.setDaemon(true);
        return thread;
    });

    private WalkData.Session shownSession;
    private String selectedKey = "";
    private boolean followLive;
    private boolean loadedSaved;
    private boolean startedThisScreen;
    private boolean followUser = true;
    private boolean userCentered;
    private boolean walkingLastState;
    private boolean needsFitAfterWalk;
    private boolean locationRegistered;
    private boolean exporting;

    private final ActivityResultLauncher<String[]> permissionLauncher =
            registerForActivityResult(new ActivityResultContracts.RequestMultiplePermissions(), result -> {
                if (hasFineLocation()) {
                    startWalkAfterChecks();
                } else {
                    Ui.toast(this, R.string.walk_permission_needed);
                    render();
                }
            });

    private final LocationListener locationListener = new LocationListener() {
        @Override
        public void onLocationChanged(Location location) {
            handleLocation(location);
        }

        @Override
        public void onStatusChanged(String provider, int status, Bundle extras) {
        }

        @Override
        public void onProviderEnabled(String provider) {
        }

        @Override
        public void onProviderDisabled(String provider) {
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        b = ActivityWalkBinding.inflate(getLayoutInflater());
        setContentView(b.getRoot());
        Ui.paintSystemBars(this);

        repo = PixieApp.from(this).repo();
        store = new WalkStore(this);
        locationManager = (LocationManager) getSystemService(Context.LOCATION_SERVICE);

        b.map.setListener(new OsmMapView.Listener() {
            @Override
            public void onUserGesture() {
                followUser = false;
            }

            @Override
            public void onMarkerTap(String key) {
                if (key != null && !key.isEmpty()) {
                    selectedKey = key;
                    render();
                }
            }
        });
        b.btnBack.setOnClickListener(v -> finish());
        b.btnCenter.setOnClickListener(v -> centerOnSelectedOrUser());
        b.btnZoomIn.setOnClickListener(v -> b.map.zoomBy(1.0));
        b.btnZoomOut.setOnClickListener(v -> b.map.zoomBy(-1.0));
        b.btnTargets.setOnClickListener(v -> showTargetsDialog());
        b.targetCard.setOnClickListener(v -> showTargetsDialog());
        b.btnSessions.setOnClickListener(v -> showSessionsDialog());
        b.btnExport.setOnClickListener(v -> exportShown());
        b.btnWalk.setOnClickListener(v -> onWalkButton());

        loadLatestSaved();
        render();
    }

    @Override
    protected void onResume() {
        super.onResume();
        repo.addListener(this);
        if (hasFineLocation()) {
            startLocationUpdates();
        }
        render();
    }

    @Override
    protected void onPause() {
        repo.removeListener(this);
        stopLocationUpdates();
        super.onPause();
    }

    @Override
    protected void onStop() {
        if (repo.walking) {
            repo.stopWalk();
        }
        getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        super.onStop();
    }

    @Override
    protected void onDestroy() {
        stopLocationUpdates();
        io.shutdownNow();
        main.removeCallbacksAndMessages(null);
        super.onDestroy();
    }

    @Override
    public void onState() {
        boolean wasWalking = walkingLastState;
        walkingLastState = repo.walking;
        if (followLive) {
            WalkData.Session live = repo.walkSnapshot();
            if (live != null) {
                shownSession = live;
            }
        }
        if (wasWalking && !walkingLastState) {
            followLive = true;
            loadedSaved = false;
            WalkData.Session live = repo.walkSnapshot();
            if (live != null) {
                shownSession = live;
            }
            needsFitAfterWalk = true;
            followUser = false;
        }
        render();
    }

    private void loadLatestSaved() {
        io.execute(() -> {
            List<WalkData.Session> sessions = store.list();
            main.post(() -> {
                if (isFinishing() || isDestroyed()) {
                    return;
                }
                if (!followLive && !repo.walking && shownSession == null && !sessions.isEmpty()) {
                    shownSession = sessions.get(0);
                    loadedSaved = true;
                    requestFit(shownSession);
                }
                render();
            });
        });
    }

    private boolean hasFineLocation() {
        return checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION)
                == PackageManager.PERMISSION_GRANTED;
    }

    private void onWalkButton() {
        if (repo.walking) {
            repo.stopWalk();
            return;
        }
        if (repo.scanning || repo.attacking || repo.capturing
                || repo.harvestingPmkid || repo.auditing) {
            Ui.toast(this, R.string.walk_busy);
            return;
        }
        if (!hasFineLocation()) {
            permissionLauncher.launch(new String[]{
                    Manifest.permission.ACCESS_FINE_LOCATION,
                    Manifest.permission.ACCESS_COARSE_LOCATION
            });
            return;
        }
        startWalkAfterChecks();
    }

    private void startWalkAfterChecks() {
        if (repo.walking || isFinishing() || isDestroyed()) {
            return;
        }
        if (locationManager == null
                || !locationManager.isProviderEnabled(LocationManager.GPS_PROVIDER)) {
            new MaterialAlertDialogBuilder(this)
                    .setTitle(R.string.walk_location_off_title)
                    .setMessage(R.string.walk_location_off_body)
                    .setPositiveButton(R.string.walk_location_settings,
                            (dialog, which) -> startActivity(
                                    new Intent(Settings.ACTION_LOCATION_SOURCE_SETTINGS)))
                    .setNegativeButton(R.string.generic_cancel, null)
                    .show();
            return;
        }
        if (!locationRegistered) {
            startLocationUpdates();
        }
        followLive = true;
        loadedSaved = false;
        startedThisScreen = true;
        shownSession = null;
        selectedKey = "";
        followUser = true;
        userCentered = false;
        needsFitAfterWalk = false;
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        repo.startWalk();
        if (repo.walking && repo.hasGpsFix()) {
            b.map.setCenter(repo.gpsLatitude(), repo.gpsLongitude(), 17.5);
            userCentered = true;
        }
        render();
    }

    private void startLocationUpdates() {
        if (locationRegistered || locationManager == null || !hasFineLocation()) {
            return;
        }
        Location best = null;
        try {
            Location gps = locationManager.getLastKnownLocation(LocationManager.GPS_PROVIDER);
            Location network = locationManager.getLastKnownLocation(LocationManager.NETWORK_PROVIDER);
            if (gps != null && network != null) {
                best = gps.getTime() >= network.getTime() ? gps : network;
            } else if (gps != null) {
                best = gps;
            } else {
                best = network;
            }
        } catch (Exception ignored) {
            // no last known fix yet
        }
        if (best != null) {
            handleLocation(best);
        }
        boolean any = false;
        try {
            if (locationManager.getAllProviders().contains(LocationManager.GPS_PROVIDER)) {
                locationManager.requestLocationUpdates(
                        LocationManager.GPS_PROVIDER, 1000L, 0f, locationListener);
                any = true;
            }
        } catch (Exception ignored) {
            // provider unavailable
        }
        try {
            if (locationManager.getAllProviders().contains(LocationManager.NETWORK_PROVIDER)) {
                locationManager.requestLocationUpdates(
                        LocationManager.NETWORK_PROVIDER, 1500L, 0f, locationListener);
                any = true;
            }
        } catch (Exception ignored) {
            // provider unavailable
        }
        locationRegistered = any;
    }

    private void stopLocationUpdates() {
        if (!locationRegistered || locationManager == null) {
            return;
        }
        try {
            locationManager.removeUpdates(locationListener);
        } catch (Exception ignored) {
            // already detached
        }
        locationRegistered = false;
    }

    private void handleLocation(Location location) {
        if (location == null) {
            return;
        }
        long time = location.getTime() > 0L ? location.getTime() : System.currentTimeMillis();
        float accuracy = location.hasAccuracy() ? location.getAccuracy() : 0f;
        repo.updateGps(location.getLatitude(), location.getLongitude(), accuracy, time);
        if (repo.walking) {
            if (!userCentered) {
                b.map.setCenter(location.getLatitude(), location.getLongitude(), 17.5);
                userCentered = true;
            } else if (followUser) {
                b.map.centerOn(location.getLatitude(), location.getLongitude());
            }
            render();
        } else {
            b.map.setUserLocation(repo.gpsLatitude(), repo.gpsLongitude(),
                    repo.gpsAccuracy(), repo.hasGpsFix());
        }
    }

    public void render() {
        if (b == null) {
            return;
        }
        WalkData.Session session = shownSession;
        if (followLive) {
            WalkData.Session live = repo.walkSnapshot();
            if (live != null) {
                session = live;
                shownSession = live;
            }
        }

        boolean hasData = session != null && (!session.tracks.isEmpty() || !session.path.isEmpty());
        int passes = session == null ? 0 : session.passCount;
        int apCount = session == null ? 0 : session.apCount();
        int clientCount = session == null ? 0 : session.clientCount();
        int samples = session == null ? 0 : session.sampleCount();
        long elapsedMs = session == null ? 0L
                : Math.max(0L, (session.endedMs > 0L ? session.endedMs : System.currentTimeMillis())
                - session.startedMs);

        if (repo.error != null && (repo.walking || startedThisScreen)) {
            b.statusText.setText(getString(R.string.walk_status_error, errorText(repo.error)));
        } else if (repo.walking) {
            if (repo.hasGpsFix()) {
                float accuracy = repo.gpsAccuracy();
                b.statusText.setText(accuracy > 0f
                        ? getString(R.string.walk_gps_ready, accuracy)
                        : getString(R.string.walk_gps_accuracy_unknown));
            } else {
                b.statusText.setText(R.string.walk_gps_waiting);
            }
        } else if (hasData) {
            if (loadedSaved) {
                b.statusText.setText(R.string.walk_status_loaded);
            } else if (repo.walkSavedPath != null && !repo.walkSavedPath.isEmpty()) {
                b.statusText.setText(R.string.walk_status_stopped);
            } else {
                b.statusText.setText(R.string.walk_status_finished);
            }
        } else {
            b.statusText.setText(R.string.walk_status_idle);
        }
        if (samples == 0 && (session == null || session.path.isEmpty())) {
            b.statsText.setText(R.string.walk_stats_short);
        } else {
            b.statsText.setText(getString(R.string.walk_stats, passes, apCount,
                    clientCount, samples, formatDuration(elapsedMs)));
        }

        WalkData.Track selected = null;
        if (session != null && !selectedKey.isEmpty()) {
            selected = session.findKey(selectedKey);
            if (selected == null) {
                selectedKey = "";
            }
        }
        if (selected == null && session != null && !session.tracks.isEmpty()) {
            selected = pickMeterTrack(session);
            selectedKey = selected == null ? "" : selected.key();
        }

        List<OsmMapView.Marker> markers = new ArrayList<>();
        List<OsmMapView.HeatSample> heat = new ArrayList<>();
        if (session != null) {
            for (WalkData.Track track : session.tracks) {
                WalkData.Estimate estimate = LocationMath.estimate(track.samples);
                if (!estimate.valid) {
                    continue;
                }
                OsmMapView.Marker marker = new OsmMapView.Marker();
                marker.key = track.key();
                marker.lat = estimate.lat;
                marker.lon = estimate.lon;
                marker.label = markerLabel(track, estimate.bestRssi);
                marker.color = markerColor(estimate.bestRssi);
                marker.client = track.isClient();
                boolean isSelected = selected != null
                        && track.key().equalsIgnoreCase(selected.key());
                marker.selected = isSelected;
                marker.showLabel = true;
                marker.radiusM = 0f;
                marker.radiusColor = marker.color;
                markers.add(marker);
                for (WalkData.Sample sample : track.samples) {
                    if (LocationMath.finite(sample.lat, sample.lon)) {
                        heat.add(new OsmMapView.HeatSample(sample.lat, sample.lon, sample.rssi));
                    }
                }
            }
            Collections.sort(markers, (a, b) -> Boolean.compare(a.selected, b.selected));
            b.map.setPath(session.path);
            b.map.setMarkers(markers);
            b.map.setHeatSamples(heat);
            renderTarget(selected, selected == null
                    ? null : LocationMath.estimate(selected.samples));
        } else {
            b.map.setPath(null);
            b.map.setMarkers(null);
            b.map.setHeatSamples(null);
            renderTarget(null, null);
        }
        renderLiveMeters(session);
        b.map.setUserLocation(repo.gpsLatitude(), repo.gpsLongitude(),
                repo.gpsAccuracy(), repo.hasGpsFix());
        renderSignalMeter(selected);
        if (needsFitAfterWalk && session != null
                && (!session.tracks.isEmpty() || !session.path.isEmpty())) {
            needsFitAfterWalk = false;
            requestFit(session);
        }

        boolean busy = repo.scanning || repo.attacking || repo.capturing
                || repo.harvestingPmkid || repo.auditing;
        b.btnWalk.setText(repo.walking ? R.string.walk_stop : R.string.walk_start);
        b.btnWalk.setEnabled(repo.walking || !busy);
        b.btnSessions.setEnabled(!repo.walking);
        b.btnTargets.setEnabled(session != null && !session.tracks.isEmpty());
        b.btnExport.setEnabled(!exporting && hasData);
        if (!exporting) {
            b.btnExport.setText(R.string.walk_export);
        }
    }

    private String errorText(PixieError error) {
        if (error.kind == PixieError.Kind.NO_BEACONS) {
            return getString(R.string.err_no_beacons, error.rxFrames);
        }
        return getString(error.messageRes());
    }

    private void renderTarget(WalkData.Track track, WalkData.Estimate estimate) {
        if (track == null) {
            b.targetTitle.setText(R.string.walk_target_none_title);
            b.targetMeta.setText(R.string.walk_target_none_body);
            b.targetLocation.setVisibility(android.view.View.GONE);
            b.signalRow.setVisibility(android.view.View.GONE);
            return;
        }
        b.signalRow.setVisibility(android.view.View.VISIBLE);
        if (track.isAp()) {
            b.targetTitle.setText(track.name == null || track.name.trim().isEmpty()
                    ? getString(R.string.scan_hidden) : track.name);
            b.targetMeta.setText(getString(R.string.walk_target_ap_meta,
                    track.bssid, track.channel, track.bestRssi, track.samples.size()));
        } else {
            b.targetTitle.setText(getString(R.string.walk_target_client_title, track.id));
            String association;
            if (!track.ssid.isEmpty() && !track.bssid.isEmpty()) {
                association = track.ssid + " \u00b7 " + track.bssid;
            } else if (!track.bssid.isEmpty()) {
                association = track.bssid;
            } else if (!track.ssid.isEmpty()) {
                association = track.ssid;
            } else {
                association = getString(R.string.walk_target_client_unknown_ap);
            }
            b.targetMeta.setText(getString(R.string.walk_target_client_meta,
                    association, track.bestRssi, track.samples.size()));
        }
        b.targetLocation.setVisibility(android.view.View.VISIBLE);
        if (estimate != null && estimate.valid) {
            b.targetLocation.setText(getString(R.string.walk_target_location,
                    estimate.lat, estimate.lon));
        } else {
            b.targetLocation.setText(R.string.walk_target_no_location);
        }
    }

    private WalkData.Track pickMeterTrack(WalkData.Session session) {
        WalkData.Track best = null;
        for (WalkData.Track track : session.tracks) {
            if (track.samples.isEmpty()) {
                continue;
            }
            if (best == null) {
                best = track;
                continue;
            }
            boolean bestAp = best.isAp();
            if (track.isAp() != bestAp) {
                if (track.isAp()) {
                    best = track;
                }
                continue;
            }
            if (track.bestRssi > best.bestRssi) {
                best = track;
            }
        }
        return best;
    }

    private void renderLiveMeters(WalkData.Session session) {
        b.liveMeters.removeAllViews();
        if (session == null || session.tracks.isEmpty()) {
            return;
        }
        List<WalkData.Track> tracks = new ArrayList<>();
        for (WalkData.Track track : session.tracks) {
            if (!track.samples.isEmpty()) {
                tracks.add(track);
            }
        }
        Collections.sort(tracks, (a, b) -> {
            boolean aAp = a.isAp();
            boolean bAp = b.isAp();
            if (aAp != bAp) {
                return aAp ? -1 : 1;
            }
            int ar = a.samples.get(a.samples.size() - 1).rssi;
            int br = b.samples.get(b.samples.size() - 1).rssi;
            return Integer.compare(br, ar);
        });
        float density = getResources().getDisplayMetrics().density;
        for (WalkData.Track track : tracks) {
            int size = track.samples.size();
            int current = track.samples.get(size - 1).rssi;
            int previous = size > 1 ? track.samples.get(size - 2).rssi : current;
            int delta = current - previous;
            boolean isSelected = track.key().equalsIgnoreCase(selectedKey);
            LinearLayout chip = new LinearLayout(this);
            chip.setOrientation(LinearLayout.VERTICAL);
            chip.setGravity(Gravity.CENTER_HORIZONTAL);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT);
            lp.rightMargin = (int) (8 * density);
            chip.setLayoutParams(lp);
            chip.setPadding((int) (11 * density), (int) (6 * density),
                    (int) (11 * density), (int) (6 * density));
            GradientDrawable bg = new GradientDrawable();
            bg.setCornerRadius(14 * density);
            bg.setColor(isSelected ? getColor(R.color.indigo_soft) : getColor(R.color.surface));
            bg.setStroke((int) (1 * density),
                    isSelected ? getColor(R.color.indigo) : getColor(R.color.line));
            chip.setBackground(bg);
            chip.setClickable(true);
            chip.setOnClickListener(v -> {
                selectedKey = track.key();
                render();
            });

            TextView title = new TextView(this);
            String label;
            if (track.isAp()) {
                label = track.name == null || track.name.trim().isEmpty()
                        ? "(hidden)" : track.name;
            } else {
                label = track.id == null ? "client"
                        : (track.id.length() > 11 ? "C " + track.id.substring(track.id.length() - 11)
                        : "C " + track.id);
            }
            if (label.length() > 15) {
                label = label.substring(0, 14) + "\u2026";
            }
            title.setText(label);
            title.setTextSize(10.5f);
            title.setTextColor(getColor(R.color.ink_soft));
            title.setMaxLines(1);
            title.setTypeface(null, isSelected ? Typeface.BOLD : Typeface.NORMAL);
            chip.addView(title);

            TextView value = new TextView(this);
            String arrow;
            int trendColor;
            if (delta >= 2) {
                arrow = " \u25b2";
                trendColor = getColor(R.color.green);
            } else if (delta <= -2) {
                arrow = " \u25bc";
                trendColor = getColor(R.color.red);
            } else {
                arrow = "";
                trendColor = getColor(R.color.ink);
            }
            value.setText(current + " dBm" + arrow);
            value.setTextSize(12.5f);
            value.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
            value.setTextColor(trendColor);
            chip.addView(value);
            b.liveMeters.addView(chip);
        }
    }

    private void renderSignalMeter(WalkData.Track track) {
        if (track == null || track.samples.isEmpty()) {
            b.signalBars.setRssi(-120);
            b.signalNow.setText(R.string.walk_signal_none);
            b.signalNow.setTextColor(getColor(R.color.ink_soft));
            b.signalTrend.setText("");
            return;
        }
        int size = track.samples.size();
        int current = track.samples.get(size - 1).rssi;
        int previous = size > 1 ? track.samples.get(size - 2).rssi : current;
        int delta = current - previous;
        b.signalBars.setRssi(current);
        b.signalNow.setText(current + " dBm");
        b.signalNow.setTextColor(getColor(R.color.ink));
        if (delta >= 2) {
            b.signalTrend.setText(getString(R.string.walk_trend_closer, delta));
            b.signalTrend.setTextColor(getColor(R.color.green));
        } else if (delta <= -2) {
            b.signalTrend.setText(getString(R.string.walk_trend_farther, delta));
            b.signalTrend.setTextColor(getColor(R.color.red));
        } else {
            b.signalTrend.setText(R.string.walk_trend_steady);
            b.signalTrend.setTextColor(getColor(R.color.ink_soft));
        }
    }

    private static String markerLabel(WalkData.Track track, int bestRssi) {
        String base;
        if (track.isAp()) {
            base = track.name == null || track.name.trim().isEmpty() ? "(hidden)" : track.name;
        } else {
            String id = track.id == null ? "" : track.id;
            base = id.length() > 11 ? "C " + id.substring(id.length() - 11) : "C " + id;
        }
        return base + " " + bestRssi;
    }

    private static int markerColor(int rssi) {
        if (rssi >= -55) {
            return 0xFFD92D20;
        }
        if (rssi >= -68) {
            return 0xFFF79009;
        }
        if (rssi >= -80) {
            return 0xFF3B36C9;
        }
        return 0xFF8A93A3;
    }

    private void showTargetsDialog() {
        final WalkData.Session session = shownSession;
        if (session == null || session.tracks.isEmpty()) {
            return;
        }
        final List<WalkData.Track> tracks = new ArrayList<>(session.tracks);
        Collections.sort(tracks, (a, b) -> {
            boolean as = !a.samples.isEmpty();
            boolean bs = !b.samples.isEmpty();
            if (as != bs) {
                return as ? -1 : 1;
            }
            int bySignal = Integer.compare(b.bestRssi, a.bestRssi);
            if (bySignal != 0) {
                return bySignal;
            }
            return a.key().compareTo(b.key());
        });
        CharSequence[] labels = new CharSequence[tracks.size()];
        int checked = 0;
        for (int i = 0; i < tracks.size(); i++) {
            WalkData.Track track = tracks.get(i);
            if (track.key().equalsIgnoreCase(selectedKey)) {
                checked = i;
            }
            if (track.isAp()) {
                String title = track.name == null || track.name.trim().isEmpty()
                        ? getString(R.string.scan_hidden) : track.name;
                labels[i] = getString(R.string.walk_target_list_ap,
                        title, track.bestRssi, track.channel);
            } else {
                labels[i] = getString(R.string.walk_target_list_client,
                        track.id, track.bestRssi);
            }
        }
        new MaterialAlertDialogBuilder(this)
                .setTitle(R.string.walk_targets)
                .setSingleChoiceItems(labels, checked, (dialog, which) -> {
                    selectedKey = tracks.get(which).key();
                    dialog.dismiss();
                    render();
                })
                .setNegativeButton(R.string.generic_cancel, null)
                .show();
    }

    private void showSessionsDialog() {
        if (repo.walking) {
            Ui.toast(this, R.string.walk_sessions_busy);
            return;
        }
        io.execute(() -> {
            final List<WalkData.Session> sessions = repo.savedWalkSessions();
            main.post(() -> {
                if (isFinishing() || isDestroyed()) {
                    return;
                }
                if (sessions.isEmpty()) {
                    new MaterialAlertDialogBuilder(this)
                            .setTitle(R.string.walk_sessions_title)
                            .setMessage(R.string.walk_sessions_empty)
                            .setPositiveButton(android.R.string.ok, null)
                            .show();
                    return;
                }
                CharSequence[] labels = new CharSequence[sessions.size()];
                for (int i = 0; i < sessions.size(); i++) {
                    WalkData.Session session = sessions.get(i);
                    String title = session.name == null || session.name.trim().isEmpty()
                            ? new SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US)
                            .format(new Date(session.startedMs))
                            : session.name;
                    labels[i] = getString(R.string.walk_session_item,
                            title, session.apCount(), session.clientCount());
                }
                new MaterialAlertDialogBuilder(this)
                        .setTitle(R.string.walk_sessions_title)
                        .setItems(labels, (dialog, which) -> {
                            followLive = false;
                            loadedSaved = true;
                            startedThisScreen = false;
                            shownSession = sessions.get(which);
                            selectedKey = "";
                            needsFitAfterWalk = false;
                            requestFit(shownSession);
                            render();
                        })
                        .setNegativeButton(R.string.generic_cancel, null)
                        .show();
            });
        });
    }

    private void exportShown() {
        WalkData.Session current = shownSession;
        if (followLive) {
            WalkData.Session live = repo.walkSnapshot();
            if (live != null) {
                current = live;
            }
        }
        if (current == null || (current.tracks.isEmpty() && current.path.isEmpty())) {
            Ui.toast(this, R.string.walk_export_empty);
            return;
        }
        final WalkData.Session copy = WalkData.copy(current);
        exporting = true;
        b.btnExport.setEnabled(false);
        b.btnExport.setText(R.string.walk_exporting);
        io.execute(() -> {
            final String csvPath;
            final String geoPath;
            try {
                String base = copy.id == null || copy.id.trim().isEmpty()
                        ? "walk" : copy.id.replaceAll("[^A-Za-z0-9_-]", "_");
                csvPath = repo.publishText(base + ".csv", store.csv(copy), "text/csv", "walk");
                String geo = "";
                try {
                    geo = store.geoJson(copy);
                } catch (Exception ignored) {
                    geo = "";
                }
                geoPath = geo.isEmpty() ? ""
                        : repo.publishText(base + ".geojson", geo, "application/geo+json", "walk");
            } catch (Exception e) {
                main.post(() -> finishExport("", ""));
                return;
            }
            main.post(() -> finishExport(csvPath, geoPath));
        });
    }

    private void finishExport(String csvPath, String geoPath) {
        exporting = false;
        if (b == null || isFinishing() || isDestroyed()) {
            return;
        }
        b.btnExport.setText(R.string.walk_export);
        render();
        String shown = csvPath != null && !csvPath.isEmpty() ? csvPath : geoPath;
        if (shown != null && !shown.isEmpty()) {
            Ui.toast(this, getString(R.string.walk_export_done, shown));
        } else {
            Ui.toast(this, R.string.walk_export_failed);
        }
    }

    private void centerOnSelectedOrUser() {
        WalkData.Session session = shownSession;
        if (followLive) {
            WalkData.Session live = repo.walkSnapshot();
            if (live != null) {
                session = live;
            }
        }
        if (session != null) {
            WalkData.Track selected = session.findKey(selectedKey);
            if (selected != null) {
                WalkData.Estimate estimate = LocationMath.estimate(selected.samples);
                if (estimate.valid) {
                    b.map.setCenter(estimate.lat, estimate.lon, 18.0);
                    followUser = false;
                    return;
                }
            }
        }
        if (repo.hasGpsFix()) {
            b.map.setCenter(repo.gpsLatitude(), repo.gpsLongitude(), 17.5);
            followUser = true;
            userCentered = true;
        }
    }

    private void requestFit(final WalkData.Session session) {
        if (session == null || b == null) {
            return;
        }
        b.map.post(() -> {
            if (b == null || isFinishing() || isDestroyed()) {
                return;
            }
            List<double[]> points = new ArrayList<>();
            for (WalkData.GpsPoint point : session.path) {
                if (LocationMath.finite(point.lat, point.lon)) {
                    points.add(new double[]{point.lat, point.lon});
                }
            }
            for (WalkData.Track track : session.tracks) {
                WalkData.Estimate estimate = LocationMath.estimate(track.samples);
                if (estimate.valid) {
                    points.add(new double[]{estimate.lat, estimate.lon});
                }
            }
            if (!points.isEmpty()) {
                b.map.fitBounds(points);
            }
        });
    }

    private static String formatDuration(long millis) {
        long seconds = Math.max(0L, millis / 1000L);
        return String.format(Locale.US, "%d:%02d", seconds / 60L, seconds % 60L);
    }
}
