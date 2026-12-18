package ma.pixiedust.app.ui;

import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.net.Uri;
import android.os.Bundle;

import androidx.appcompat.app.AppCompatActivity;

import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.HashSet;
import java.util.Set;

import ma.pixiedust.app.PixieApp;
import ma.pixiedust.app.R;
import ma.pixiedust.app.core.Data;
import ma.pixiedust.app.databinding.ActivityToolsBinding;

/**
 * The tools screen behind the header icon: the offline WPA cracker, the PBKDF2
 * speed test, the real settings and the project link.
 *
 * <p>It exists because four header icons no longer fit: the scan screen keeps
 * the radio work, and everything that does not touch the adapter lives here.
 */
public class ToolsActivity extends AppCompatActivity {

    /** The repository the update check already reads its manifest from. */
    private static final String GITHUB =
            "https://github.com/mohadexter/PixieCoreX";

    private ActivityToolsBinding b;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        b = ActivityToolsBinding.inflate(getLayoutInflater());
        setContentView(b.getRoot());
        Ui.paintSystemBars(this);

        b.btnBack.setOnClickListener(v -> finish());
        b.rowCracker.setOnClickListener(v ->
                startActivity(new Intent(this, CrackActivity.class)));
        b.rowConvert.setOnClickListener(v ->
                startActivity(new Intent(this, ConvertActivity.class)));
        b.rowHashTool.setOnClickListener(v ->
                startActivity(new Intent(this, HashToolActivity.class)));
        b.rowSpeed.setOnClickListener(v ->
                startActivity(new Intent(this, SpeedTestActivity.class)));
        b.rowSettings.setOnClickListener(v ->
                startActivity(new Intent(this, SettingsActivity.class)));
        b.rowRogue.setOnClickListener(v -> showRogueCheck());
        b.rowWalk.setOnClickListener(v ->
                startActivity(new Intent(this, WalkActivity.class)));
        b.rowNetworkMap.setOnClickListener(v ->
                startActivity(new Intent(this, NetworkMapActivity.class)));
        b.rowImport.setOnClickListener(v -> {
            Intent intent = new Intent(this, HistoryActivity.class);
            intent.putExtra("auto_import", true);
            startActivity(intent);
        });
        b.rowGithub.setOnClickListener(v -> openProject());

        b.versionText.setText(getString(R.string.tools_version, versionName()));
    }

    /**
     * Read-only analysis of the last scan: the same SSID advertised by several
     * BSSIDs, or by one AP open and one secured (the classic twin/downgrade).
     * Nothing is transmitted; it only compares what the scan already heard.
     */
    private void showRogueCheck() {
        List<Data.AccessPoint> aps = PixieApp.from(this).repo().accessPoints;
        if (aps == null || aps.isEmpty()) {
            new MaterialAlertDialogBuilder(this)
                    .setTitle(R.string.rogue_title)
                    .setMessage(R.string.rogue_none_scan)
                    .setPositiveButton(android.R.string.ok, null)
                    .show();
            return;
        }

        Map<String, List<Data.AccessPoint>> groups = new LinkedHashMap<>();
        for (Data.AccessPoint ap : aps) {
            if (ap == null || ap.isHidden()) {
                continue;
            }
            List<Data.AccessPoint> group = groups.get(ap.ssid);
            if (group == null) {
                group = new java.util.ArrayList<>();
                groups.put(ap.ssid, group);
            }
            group.add(ap);
        }

        StringBuilder report = new StringBuilder();
        for (Map.Entry<String, List<Data.AccessPoint>> entry : groups.entrySet()) {
            List<Data.AccessPoint> group = entry.getValue();
            if (group.size() < 2) {
                continue;
            }
            Set<String> ouis = new HashSet<>();
            Set<String> security = new HashSet<>();
            for (Data.AccessPoint ap : group) {
                String bssid = ap.bssid == null ? "" : ap.bssid;
                ouis.add(bssid.length() >= 8 ? bssid.substring(0, 8).toUpperCase() : bssid);
                security.add(ap.encryption == null || ap.encryption.trim().isEmpty()
                        ? "OPEN" : ap.encryption.trim().toUpperCase());
            }
            if (ouis.size() < 2 && security.size() < 2) {
                continue;   // same radio, same security: a normal multi-BSSID setup
            }
            report.append(getString(R.string.rogue_group, entry.getKey(), group.size()))
                    .append('\n');
            for (Data.AccessPoint ap : group) {
                String vendor = ap.vendor == null || ap.vendor.trim().isEmpty()
                        ? getString(R.string.rogue_unknown)
                        : ap.vendor.trim();
                report.append(getString(R.string.rogue_line,
                        ap.bssid,
                        vendor,
                        ap.encryption == null || ap.encryption.trim().isEmpty()
                                ? "OPEN" : ap.encryption,
                        ap.rssi)).append('\n');
            }
            report.append('\n');
        }

        String body = report.length() == 0
                ? getString(R.string.rogue_empty)
                : report.toString().trim();
        new MaterialAlertDialogBuilder(this)
                .setTitle(R.string.rogue_title)
                .setMessage(body)
                .setPositiveButton(android.R.string.ok, null)
                .show();
    }

    private void openProject() {
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(GITHUB)));
        } catch (ActivityNotFoundException e) {
            Ui.toast(this, R.string.tools_no_browser);
        }
    }

    private String versionName() {
        try {
            PackageInfo info = getPackageManager().getPackageInfo(getPackageName(), 0);
            return info.versionName == null ? "" : info.versionName;
        } catch (Exception e) {
            return "";
        }
    }
}
