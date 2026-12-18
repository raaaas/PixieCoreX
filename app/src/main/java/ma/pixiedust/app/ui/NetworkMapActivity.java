package ma.pixiedust.app.ui;

import android.Manifest;
import android.content.pm.PackageManager;
import android.hardware.usb.UsbDevice;
import android.os.Build;
import android.os.Bundle;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.View;
import android.view.WindowManager;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.appcompat.app.AppCompatActivity;

import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

import ma.pixiedust.app.PixieApp;
import ma.pixiedust.app.R;
import ma.pixiedust.app.core.Bridge;
import ma.pixiedust.app.core.Data;
import ma.pixiedust.app.core.HistoryStore;
import ma.pixiedust.app.core.LanScanner;
import ma.pixiedust.app.core.Repo;
import ma.pixiedust.app.databinding.ActivityNetworkMapBinding;

/** Select an AP, show monitor-heard clients, and run a password-gated LAN device scan. */
public class NetworkMapActivity extends AppCompatActivity implements Repo.Listener {

    private static final Pattern MAC_PATTERN = Pattern.compile(
            "^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$");

    private ActivityNetworkMapBinding b;
    private Repo repo;
    private HistoryStore history;
    private Bridge bridge;
    private LanScanner lanScanner;

    private final List<Data.AccessPoint> networks = new ArrayList<>();
    private final List<LanScanner.Device> lanDevices = new ArrayList<>();
    private final Map<String, DeviceEntry> entries = new LinkedHashMap<>();
    private final Map<String, String> vendorCache = new HashMap<>();

    private Data.AccessPoint selectedAp;
    private String selectedNodeKey = "";
    private String statusMessage = "";
    private boolean scanningLan;
    private boolean passwordEdited;
    private boolean suppressWatcher;
    private boolean autoMonitorStarted;
    private boolean autoSelectFirstDevice;
    private boolean autoScanRequested;

    private final ActivityResultLauncher<String[]> permissionLauncher =
            registerForActivityResult(new ActivityResultContracts.RequestMultiplePermissions(), result -> {
                if (hasWifiPermission()) {
                    beginActiveScan();
                } else {
                    statusMessage = getString(R.string.network_map_permission_needed);
                    render();
                }
            });

    private static final class DeviceEntry {
        String key = "";
        String mac = "";
        String ip = "";
        String hostname = "";
        String ssid = "";
        int rssi = -127;
        boolean wifi;
        boolean lan;
        final List<Integer> ports = new ArrayList<>();
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        b = ActivityNetworkMapBinding.inflate(getLayoutInflater());
        setContentView(b.getRoot());
        Ui.paintSystemBars(this);

        PixieApp app = PixieApp.from(this);
        repo = app.repo();
        history = repo.history();
        bridge = new Bridge();
        lanScanner = new LanScanner(this);

        Data.AccessPoint initial = Ui.getAp(getIntent());
        if (initial != null) {
            selectedAp = initial;
        }
        autoScanRequested = getIntent() != null
                && getIntent().getBooleanExtra("auto_scan", false);

        b.btnBack.setOnClickListener(v -> finish());
        b.apCard.setOnClickListener(v -> showPicker());
        b.btnPick.setOnClickListener(v -> showPicker());
        b.btnScanNetwork.setOnClickListener(v -> onScanNetworkClick());
        b.passwordInput.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {
            }

            @Override
            public void onTextChanged(CharSequence s, int start, int before, int count) {
            }

            @Override
            public void afterTextChanged(Editable s) {
                if (!suppressWatcher) {
                    passwordEdited = true;
                    updatePasswordSource();
                    updateScanControls();
                }
            }
        });
        b.networkMap.setOnNodeTap(key -> {
            selectedNodeKey = key == null ? "" : key;
            render();
        });

        loadNetworks();
        if (selectedAp != null) {
            loadPasswordFromHistory();
        }
        render();
    }

    @Override
    protected void onResume() {
        super.onResume();
        repo.addListener(this);
        maybeAutoMonitor();
        loadNetworks();
        if (selectedAp != null && !passwordEdited && !scanningLan) {
            loadPasswordFromHistory();
        }
        render();
        if (autoScanRequested && selectedAp != null && !scanningLan) {
            autoScanRequested = false;
            boolean open = isOpen(selectedAp);
            String password = b.passwordInput.getText().toString().trim();
            if (open || !password.isEmpty()) {
                if (!hasWifiPermission()) {
                    requestWifiPermission();
                } else {
                    beginActiveScan();
                }
            }
        }
    }

    @Override
    protected void onPause() {
        repo.removeListener(this);
        super.onPause();
    }

    @Override
    protected void onDestroy() {
        if (lanScanner != null) {
            lanScanner.cancel();
        }
        getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        super.onDestroy();
    }

    @Override
    public void onState() {
        loadNetworks();
        if (selectedAp != null && !passwordEdited && !scanningLan) {
            loadPasswordFromHistory();
        }
        render();
    }

    private void maybeAutoMonitor() {
        if (autoMonitorStarted) {
            return;
        }
        if (repo.scanning || repo.attacking || repo.capturing || repo.harvestingPmkid
                || repo.auditing || repo.walking) {
            return;
        }
        UsbDevice device = PixieApp.from(this).usb().findAttached();
        if (device == null || !PixieApp.from(this).usb().hasPermission(device)) {
            return;
        }
        autoMonitorStarted = true;
        repo.triggerScan(false);
    }

    private void loadNetworks() {
        List<Data.AccessPoint> next = new ArrayList<>(repo.accessPoints);
        Collections.sort(next, (a, b) -> {
            int bySignal = Integer.compare(b.rssi, a.rssi);
            return bySignal != 0 ? bySignal : a.bssid.compareToIgnoreCase(b.bssid);
        });
        networks.clear();
        networks.addAll(next);
        if (selectedAp != null) {
            for (Data.AccessPoint ap : networks) {
                if (ap.bssid != null && ap.bssid.equalsIgnoreCase(selectedAp.bssid)) {
                    selectedAp = ap;
                    break;
                }
            }
        } else if (!networks.isEmpty()) {
            selectedAp = networks.get(0);
            passwordEdited = false;
            loadPasswordFromHistory();
        }
    }

    private void selectAp(Data.AccessPoint ap) {
        if (ap == null || scanningLan) {
            return;
        }
        selectedAp = ap;
        selectedNodeKey = "";
        lanDevices.clear();
        statusMessage = "";
        passwordEdited = false;
        loadPasswordFromHistory();
        render();
    }

    private void loadPasswordFromHistory() {
        if (selectedAp == null) {
            return;
        }
        suppressWatcher = true;
        if (isOpen(selectedAp)) {
            b.passwordInput.setText("");
        } else {
            String known = history.knownPassword(selectedAp.bssid);
            b.passwordInput.setText(known);
            passwordEdited = false;
        }
        suppressWatcher = false;
        updatePasswordSource();
    }

    private boolean isOpen(Data.AccessPoint ap) {
        if (ap == null) {
            return false;
        }
        String enc = ap.encryption == null ? "" : ap.encryption.trim().toUpperCase(Locale.US);
        return enc.isEmpty() || enc.equals("OPEN") || enc.equals("NONE");
    }

    private boolean hasWifiPermission() {
        if (Build.VERSION.SDK_INT >= 33) {
            return checkSelfPermission(Manifest.permission.NEARBY_WIFI_DEVICES)
                    == PackageManager.PERMISSION_GRANTED;
        }
        return checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION)
                == PackageManager.PERMISSION_GRANTED;
    }

    private void requestWifiPermission() {
        if (Build.VERSION.SDK_INT >= 33) {
            permissionLauncher.launch(new String[]{Manifest.permission.NEARBY_WIFI_DEVICES});
        } else {
            permissionLauncher.launch(new String[]{
                    Manifest.permission.ACCESS_FINE_LOCATION,
                    Manifest.permission.ACCESS_COARSE_LOCATION
            });
        }
    }

    private void showPicker() {
        if (scanningLan) {
            return;
        }
        if (networks.isEmpty()) {
            loadNetworks();
        }
        if (networks.isEmpty()) {
            Ui.toast(this, R.string.network_map_networks_empty);
            return;
        }
        final List<Data.AccessPoint> list = new ArrayList<>(networks);
        CharSequence[] labels = new CharSequence[list.size()];
        int checked = 0;
        for (int i = 0; i < list.size(); i++) {
            Data.AccessPoint ap = list.get(i);
            if (selectedAp != null && ap.bssid != null
                    && ap.bssid.equalsIgnoreCase(selectedAp.bssid)) {
                checked = i;
            }
            String name = ap.displayName(getString(R.string.scan_hidden));
            String enc = ap.encryption == null || ap.encryption.isEmpty() ? "OPEN" : ap.encryption;
            labels[i] = getString(R.string.network_map_network_row,
                    name, ap.bssid, enc + " \u00b7 " + ap.rssi + " dBm");
        }
        new MaterialAlertDialogBuilder(this)
                .setTitle(R.string.network_map_networks_title)
                .setSingleChoiceItems(labels, checked, (dialog, which) -> {
                    dialog.dismiss();
                    selectAp(list.get(which));
                })
                .setNegativeButton(R.string.generic_cancel, null)
                .show();
    }

    private void onScanNetworkClick() {
        if (scanningLan || selectedAp == null) {
            return;
        }
        boolean open = isOpen(selectedAp);
        String password = b.passwordInput.getText().toString().trim();
        if (!open && password.isEmpty()) {
            updateScanControls();
            return;
        }
        if (!hasWifiPermission()) {
            requestWifiPermission();
            return;
        }
        beginActiveScan();
    }

    private void beginActiveScan() {
        if (scanningLan || selectedAp == null) {
            return;
        }
        final boolean open = isOpen(selectedAp);
        final String password = open ? "" : b.passwordInput.getText().toString().trim();
        if (!open && password.isEmpty()) {
            return;
        }
        scanningLan = true;
        autoSelectFirstDevice = true;
        lanDevices.clear();
        selectedNodeKey = "";
        statusMessage = getString(R.string.network_map_scan_started);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        render();

        final String ssid = selectedAp.ssid == null ? "" : selectedAp.ssid;
        final String bssid = selectedAp.bssid == null ? "" : selectedAp.bssid;
        final boolean wpa3 = selectedAp.wpa3;
        final boolean transition = selectedAp.transition;
        lanScanner.scan(ssid, bssid, password, open, wpa3, transition,
                new LanScanner.Listener() {
                    @Override
                    public void onProgress(String message) {
                        runOnUiThread(() -> {
                            if (!scanningLan || isFinishing() || isDestroyed()) {
                                return;
                            }
                            statusMessage = message == null ? "" : message;
                            render();
                        });
                    }

                    @Override
                    public void onFinished(List<LanScanner.Device> devices, String ip,
                                           String gateway, String subnet) {
                        if (devices != null) {
                            for (LanScanner.Device device : devices) {
                                if (device.mac != null && !device.mac.isEmpty()) {
                                    vendorFor(device.mac);
                                }
                            }
                        }
                        final int count = devices == null ? 0 : devices.size();
                        runOnUiThread(() -> {
                            if (isFinishing() || isDestroyed()) {
                                return;
                            }
                            scanningLan = false;
                            getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
                            lanDevices.clear();
                            if (devices != null) {
                                lanDevices.addAll(devices);
                            }
                            statusMessage = getString(R.string.network_map_scan_done,
                                    count, ip == null ? "" : ip, subnet == null ? "" : subnet);
                            selectedNodeKey = "";
                            render();
                        });
                    }

                    @Override
                    public void onError(String message) {
                        final String detail = message == null ? "" : message;
                        runOnUiThread(() -> {
                            if (isFinishing() || isDestroyed()) {
                                return;
                            }
                            scanningLan = false;
                            getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
                            statusMessage = getString(R.string.network_map_scan_failed, detail);
                            render();
                        });
                    }
                });
    }

    private void render() {
        if (b == null) {
            return;
        }
        if (selectedAp == null) {
            b.apTitle.setText(R.string.network_map_no_ap_title);
            b.apMeta.setText(R.string.network_map_no_ap_meta);
        } else {
            b.apTitle.setText(selectedAp.displayName(getString(R.string.scan_hidden)));
            String enc = selectedAp.encryption == null || selectedAp.encryption.isEmpty()
                    ? "OPEN" : selectedAp.encryption;
            b.apMeta.setText(selectedAp.bssid + " \u00b7 " + enc
                    + " \u00b7 " + getString(R.string.scan_ch, selectedAp.channel)
                    + " \u00b7 " + selectedAp.rssi + " dBm");
        }
        updatePasswordUi();
        updateScanControls();
        rebuildEntries();
        b.networkMap.setNodes(buildMapNodes());
        int monitorCount = currentMonitorClients().size();
        b.statsText.setText(getString(R.string.network_map_stats,
                monitorCount, lanDevices.size()));
        String status;
        if (scanningLan) {
            status = statusMessage.isEmpty()
                    ? getString(R.string.network_map_scan_started) : statusMessage;
        } else if (!statusMessage.isEmpty()) {
            status = statusMessage;
        } else if (repo.scanning) {
            status = getString(R.string.network_map_monitor_scanning);
        } else {
            status = getString(R.string.network_map_status_idle);
        }
        b.statusText.setText(status);
        b.progress.setVisibility(scanningLan ? View.VISIBLE : View.GONE);
        renderDeviceDetail();
    }

    private void updatePasswordUi() {
        boolean open = selectedAp != null && isOpen(selectedAp);
        String current = b.passwordInput.getText().toString();
        if (selectedAp == null) {
            b.passwordInput.setEnabled(false);
            b.passwordSource.setText(R.string.network_map_password_required);
            return;
        }
        if (open) {
            if (!current.isEmpty()) {
                suppressWatcher = true;
                b.passwordInput.setText("");
                suppressWatcher = false;
            }
            b.passwordInput.setEnabled(false);
            b.passwordInput.setHint(R.string.network_map_open_hint);
            b.passwordSource.setText(R.string.network_map_open_hint);
            return;
        }
        b.passwordInput.setHint(R.string.network_map_password_hint);
        b.passwordInput.setEnabled(!scanningLan);
        String known = history.knownPassword(selectedAp.bssid);
        if (!scanningLan && !passwordEdited && !known.isEmpty()
                && !known.equals(current)) {
            suppressWatcher = true;
            b.passwordInput.setText(known);
            suppressWatcher = false;
            current = known;
        }
        updatePasswordSource();
    }

    private void updatePasswordSource() {
        if (selectedAp == null) {
            return;
        }
        if (isOpen(selectedAp)) {
            b.passwordSource.setText(R.string.network_map_open_hint);
            return;
        }
        String current = b.passwordInput.getText().toString().trim();
        String known = history.knownPassword(selectedAp.bssid).trim();
        if (!known.isEmpty() && known.equals(current)) {
            b.passwordSource.setText(R.string.network_map_password_history);
        } else if (!current.isEmpty()) {
            b.passwordSource.setText(R.string.network_map_password_manual);
        } else {
            b.passwordSource.setText(R.string.network_map_password_required);
        }
    }

    private void updateScanControls() {
        boolean open = selectedAp != null && isOpen(selectedAp);
        String password = b.passwordInput.getText().toString().trim();
        boolean ready = selectedAp != null && (open || !password.isEmpty());
        b.btnScanNetwork.setEnabled(!scanningLan && ready);
        b.btnScanNetwork.setText(scanningLan
                ? R.string.network_map_scanning : R.string.network_map_scan);
        b.btnPick.setEnabled(!scanningLan);
        b.apCard.setEnabled(!scanningLan);
        b.apCard.setAlpha(scanningLan ? 0.6f : 1f);
        int hintRes;
        if (selectedAp == null) {
            hintRes = R.string.network_map_hint_no_ap;
        } else if (scanningLan) {
            hintRes = R.string.network_map_hint_scanning;
        } else if (open) {
            hintRes = R.string.network_map_hint_open;
        } else if (password.isEmpty()) {
            hintRes = R.string.network_map_hint_password;
        } else {
            hintRes = R.string.network_map_hint_ready;
        }
        b.scanHint.setText(hintRes);
    }

    private List<Data.Client> currentMonitorClients() {
        if (selectedAp == null || repo.liveClients == null) {
            return Collections.emptyList();
        }
        List<Data.Client> list = repo.liveClients.get(
                selectedAp.bssid == null ? "" : selectedAp.bssid.toLowerCase(Locale.US));
        if (list == null || list.isEmpty()) {
            return Collections.emptyList();
        }
        List<Data.Client> copy = new ArrayList<>(list);
        Collections.sort(copy, (a, b) -> Integer.compare(b.rssi, a.rssi));
        return copy;
    }

    private void rebuildEntries() {
        entries.clear();
        for (LanScanner.Device device : lanDevices) {
            String mac = device.mac == null ? "" : device.mac.toLowerCase(Locale.US);
            String key = isValidMac(mac) ? "mac:" + mac : "ip:" + device.ip;
            DeviceEntry entry = entries.get(key);
            if (entry == null) {
                entry = new DeviceEntry();
                entry.key = key;
                entries.put(key, entry);
            }
            entry.lan = true;
            if (device.ip != null && !device.ip.isEmpty()) {
                entry.ip = device.ip;
            }
            if (!mac.isEmpty()) {
                entry.mac = mac;
            }
            if (device.hostname != null && !device.hostname.isEmpty()) {
                entry.hostname = device.hostname;
            }
            for (Integer port : device.ports) {
                if (port != null && !entry.ports.contains(port)) {
                    entry.ports.add(port);
                }
            }
            Collections.sort(entry.ports);
        }
        for (Data.Client client : currentMonitorClients()) {
            String mac = client.mac == null ? "" : client.mac.toLowerCase(Locale.US);
            if (!isValidMac(mac)) {
                continue;
            }
            String key = "mac:" + mac;
            DeviceEntry entry = entries.get(key);
            if (entry == null) {
                entry = new DeviceEntry();
                entry.key = key;
                entry.mac = mac;
                entries.put(key, entry);
            }
            entry.wifi = true;
            entry.mac = mac;
            if (client.rssi > entry.rssi) {
                entry.rssi = client.rssi;
            }
            if (client.ssid != null && !client.ssid.isEmpty()) {
                entry.ssid = client.ssid;
            }
        }
    }

    private List<NetworkMapView.Node> buildMapNodes() {
        List<NetworkMapView.Node> nodes = new ArrayList<>();
        if (selectedAp != null) {
            NetworkMapView.Node apNode = new NetworkMapView.Node();
            apNode.key = "ap";
            apNode.kind = NetworkMapView.KIND_AP;
            apNode.title = selectedAp.displayName(getString(R.string.scan_hidden));
            String enc = selectedAp.encryption == null || selectedAp.encryption.isEmpty()
                    ? "OPEN" : selectedAp.encryption;
            apNode.subtitle = selectedAp.bssid + " \u00b7 " + enc;
            apNode.selected = "ap".equals(selectedNodeKey);
            nodes.add(apNode);
        }
        for (DeviceEntry entry : entries.values()) {
            NetworkMapView.Node node = new NetworkMapView.Node();
            node.key = entry.key;
            node.kind = entry.wifi && entry.lan ? NetworkMapView.KIND_BOTH
                    : entry.wifi ? NetworkMapView.KIND_WIFI : NetworkMapView.KIND_LAN;
            String label;
            if (!entry.hostname.isEmpty()) {
                label = entry.hostname;
            } else if (!entry.ip.isEmpty()) {
                label = entry.ip;
            } else {
                String vendor = vendorFor(entry.mac);
                label = !vendor.isEmpty() ? vendor : shortMac(entry.mac);
            }
            node.title = label;
            if (entry.wifi && entry.lan) {
                node.subtitle = entry.ip.isEmpty() ? "Wi-Fi + LAN" : entry.ip;
            } else if (entry.wifi) {
                node.subtitle = entry.rssi > -127 ? entry.rssi + " dBm" : "Wi-Fi client";
            } else {
                node.subtitle = entry.ip;
            }
            node.selected = entry.key.equalsIgnoreCase(selectedNodeKey);
            nodes.add(node);
        }
        return nodes;
    }

    private void renderDeviceDetail() {
        DeviceEntry entry = selectedNodeKey.isEmpty() ? null : entries.get(selectedNodeKey);
        if (entry == null) {
            b.deviceTitle.setVisibility(View.GONE);
            b.deviceDetail.setVisibility(View.GONE);
            return;
        }
        String title = !entry.hostname.isEmpty() ? entry.hostname
                : !entry.ip.isEmpty() ? entry.ip : shortMac(entry.mac);
        b.deviceTitle.setText(title);
        StringBuilder detail = new StringBuilder();
        if (entry.wifi && entry.lan) {
            detail.append("Wi-Fi client + LAN device");
        } else if (entry.lan) {
            detail.append("LAN device (active scan)");
        } else {
            detail.append("Wi-Fi client (USB monitor)");
        }
        if (!entry.ip.isEmpty()) {
            detail.append("\nIP: ").append(entry.ip);
        }
        if (!entry.mac.isEmpty()) {
            detail.append("\nMAC: ").append(entry.mac);
            String vendor = vendorFor(entry.mac);
            if (!vendor.isEmpty()) {
                detail.append("\nVendor: ").append(vendor);
            }
        }
        if (!entry.hostname.isEmpty()) {
            detail.append("\nHostname: ").append(entry.hostname);
        }
        if (entry.wifi && entry.rssi > -127) {
            detail.append("\nSignal: ").append(entry.rssi).append(" dBm");
        }
        if (!entry.ssid.isEmpty()) {
            detail.append("\nSSID: ").append(entry.ssid);
        }
        if (!entry.ports.isEmpty()) {
            detail.append("\nOpen ports: ");
            for (int i = 0; i < entry.ports.size(); i++) {
                if (i > 0) {
                    detail.append(", ");
                }
                detail.append(entry.ports.get(i));
            }
        }
        b.deviceDetail.setText(detail.toString());
        b.deviceTitle.setVisibility(View.VISIBLE);
        b.deviceDetail.setVisibility(View.VISIBLE);
    }

    private synchronized String vendorFor(String mac) {
        if (mac == null || mac.trim().isEmpty()) {
            return "";
        }
        String key = mac.toLowerCase(Locale.US);
        if (vendorCache.containsKey(key)) {
            return vendorCache.get(key);
        }
        String vendor = "";
        try {
            vendor = bridge.lookupVendor(key);
        } catch (Throwable ignored) {
            vendor = "";
        }
        if (vendor == null) {
            vendor = "";
        }
        vendorCache.put(key, vendor);
        return vendor;
    }

    private static boolean isValidMac(String mac) {
        return mac != null && MAC_PATTERN.matcher(mac).matches();
    }

    private static String shortMac(String mac) {
        if (mac == null || mac.isEmpty()) {
            return "device";
        }
        return mac.length() > 11 ? mac.substring(mac.length() - 11) : mac;
    }
}
