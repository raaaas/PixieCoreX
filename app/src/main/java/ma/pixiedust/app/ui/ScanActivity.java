package ma.pixiedust.app.ui;

import android.Manifest;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.hardware.usb.UsbDevice;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.view.View;
import android.view.WindowManager;

import androidx.annotation.NonNull;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.content.ContextCompat;
import androidx.recyclerview.widget.LinearLayoutManager;

import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import java.util.List;

import ma.pixiedust.app.PixieApp;
import ma.pixiedust.app.R;
import ma.pixiedust.app.core.Data;
import ma.pixiedust.app.core.PixieError;
import ma.pixiedust.app.core.Prefs;
import ma.pixiedust.app.core.Repo;
import ma.pixiedust.app.core.UpdateFlow;
import ma.pixiedust.app.databinding.ActivityScanBinding;
import ma.pixiedust.app.usb.Adapters;
import ma.pixiedust.app.usb.UsbOtg;

/** The only entry point: adapter state, live scan list, error card. */
public class ScanActivity extends AppCompatActivity implements Repo.Listener {

    private ActivityScanBinding b;
    private Repo repo;
    private Prefs prefs;
    private UsbOtg usb;
    private ApAdapter adapter;
    private boolean disclaimerLaunched;
    private boolean updatesChecked;

    /** One Telegram invitation a week is plenty. */
    private static final long TELEGRAM_PROMPT_GAP_MS = 7L * 24 * 60 * 60 * 1000;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        b = ActivityScanBinding.inflate(getLayoutInflater());
        setContentView(b.getRoot());
        Ui.paintSystemBars(this);

        PixieApp app = PixieApp.from(this);
        repo = app.repo();
        prefs = app.prefs();
        usb = app.usb();

        adapter = new ApAdapter(this, this::openDetails);
        adapter.setHasStableIds(true);
        b.list.setLayoutManager(new LinearLayoutManager(this));
        b.list.setAdapter(adapter);
        b.list.setHasFixedSize(true);
        // Rows animate themselves; the default item animator would fade them
        // again on every diff update.
        b.list.setItemAnimator(null);

        b.btnScan.setOnClickListener(v -> scanNow());
        b.btnRetry.setOnClickListener(v -> {
            repo.clearError();
            scanNow();
        });
        b.btnDrivers.setOnClickListener(v -> startActivity(new Intent(this, DriversActivity.class)));
        b.btnHistory.setOnClickListener(v -> startActivity(new Intent(this, HistoryActivity.class)));
        b.btnTools.setOnClickListener(v -> startActivity(new Intent(this, ToolsActivity.class)));
        b.btnWalk.setOnClickListener(v -> startActivity(new Intent(this, WalkActivity.class)));
        b.btnAuto.setOnClickListener(v -> onAutoClicked());

        askForNotificationPermission();
        handleIntent(getIntent());
        if (prefs.isDisclaimerAccepted()) {
            maybeTelegramPrompt();
        }
    }

    /**
     * The Telegram invitation, now and then: at most once a week, only after the
     * disclaimer is behind the user, and always dismissible with one tap.
     */
    private void maybeTelegramPrompt() {
        long now = System.currentTimeMillis();
        long last = prefs.telegramPromptAt();
        if (last > 0L && now - last < TELEGRAM_PROMPT_GAP_MS) {
            return;
        }
        prefs.setTelegramPromptAt(now);
        new MaterialAlertDialogBuilder(this)
                .setIcon(R.drawable.ic_telegram)
                .setTitle(R.string.tg_prompt_title)
                .setMessage(R.string.tg_prompt_body)
                .setPositiveButton(R.string.tg_prompt_join, (dialog, which) -> openTelegram())
                .setNegativeButton(R.string.tg_prompt_later, null)
                .show();
    }

    private void openTelegram() {
        try {
            startActivity(new Intent(Intent.ACTION_VIEW,
                    Uri.parse("https://t.me/PixieDustapp")));
        } catch (Exception ignored) {
            Ui.toast(this, R.string.support_no_browser);
        }
    }

    private void onAutoClicked() {
        if (repo.autoAttacking) {
            repo.stopAutoAttack();
            Ui.toast(this, R.string.auto_stopped);
            return;
        }
        if (repo.scanning || repo.attacking || repo.capturing || repo.harvestingPmkid
                || repo.auditing || repo.walking) {
            Ui.toast(this, R.string.auto_busy);
            return;
        }
        if (usb.findAttached() == null) {
            Ui.toast(this, R.string.auto_no_adapter);
            return;
        }
        if (repo.accessPoints.isEmpty()) {
            Ui.toast(this, R.string.auto_none);
            return;
        }
        new MaterialAlertDialogBuilder(this)
                .setTitle(R.string.auto_confirm_title)
                .setMessage(R.string.auto_confirm_body)
                .setNegativeButton(R.string.generic_cancel, null)
                .setPositiveButton(R.string.auto_start, (dialog, which) -> {
                    Ui.vibrateAutoStart(this);
                    repo.startAutoAttack();
                })
                .show();
    }

    @Override
    protected void onResume() {
        super.onResume();
        repo.addListener(this);
        repo.setForeground(true);
        adapter.refreshSaved();
        if (!prefs.isDisclaimerAccepted()) {
            if (!disclaimerLaunched) {
                disclaimerLaunched = true;
                startActivity(new Intent(this, DisclaimerActivity.class));
            }
        } else {
            disclaimerLaunched = false;
            autoScanIfReady();
            if (!updatesChecked) {
                updatesChecked = true;
                UpdateFlow.onLaunch(this);
            }
        }
        render();
    }

    @Override
    protected void onPause() {
        repo.setForeground(false);
        repo.removeListener(this);
        // A fresh foreground visit is a fresh (silent) update check.
        updatesChecked = false;
        super.onPause();
    }

    @Override
    protected void onNewIntent(@NonNull Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleIntent(intent);
    }

    private void handleIntent(Intent intent) {
        if (intent != null && intent.getBooleanExtra("rescan", false)) {
            adapter.animateNextSubmit();
            repo.triggerScan(true);
            intent.removeExtra("rescan");
        }
    }

    /**
     * Notifications carry capture progress and the optional update notice. Ask
     * once on Android 13+; a refusal is respected and nothing else changes.
     */
    private void askForNotificationPermission() {
        if (Build.VERSION.SDK_INT < 33 || prefs.notificationAsked()) {
            return;
        }
        if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                == PackageManager.PERMISSION_GRANTED) {
            return;
        }
        prefs.setNotificationAsked();
        requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 21);
    }

    /** Opens the adapter without asking for permission, only when one is already granted. */
    private void autoScanIfReady() {
        if (repo.scanning || repo.attacking || repo.capturing || repo.walking
                || repo.autoAttacking || !repo.accessPoints.isEmpty()) {
            return;
        }
        UsbDevice device = usb.findAttached();
        if (device != null && usb.hasPermission(device)) {
            repo.triggerScan(false);
        }
    }

    private void openDetails(Data.AccessPoint ap) {
        NetworkSheet.show(this, ap);
    }

    /** The "plug an adapter" strip: red with none, amber with an unsupported one, green otherwise. */
    private void paintAdapterBanner(Data.UsbAdapter device) {
        UsbDevice attached = usb.findAttached();
        boolean open = !repo.adapterDescription.isEmpty();
        boolean supported = attached != null
                && Adapters.find(attached.getVendorId(), attached.getProductId()) != null;

        int color;
        if (open || supported) {
            b.adapterBanner.setBackgroundResource(R.drawable.bg_adapter_ok);
            color = ContextCompat.getColor(this, R.color.green);
            String name = open ? repo.adapterDescription
                    : (device != null && !device.productName.isEmpty() ? device.productName : "");
            b.adapterText.setText(name.isEmpty()
                    ? getString(R.string.scan_adapter_none)
                    : getString(R.string.scan_adapter_named, name));
        } else if (attached != null) {
            b.adapterBanner.setBackgroundResource(R.drawable.bg_adapter_warn);
            color = ContextCompat.getColor(this, R.color.amber);
            String name = device == null ? "" : device.productName;
            b.adapterText.setText(name.isEmpty()
                    ? getString(R.string.scan_adapter_unsupported_short)
                    : getString(R.string.scan_adapter_unsupported, name));
        } else {
            b.adapterBanner.setBackgroundResource(R.drawable.bg_adapter_off);
            color = ContextCompat.getColor(this, R.color.red);
            b.adapterText.setText(R.string.scan_adapter_none);
        }
        b.adapterText.setTextColor(color);
        b.adapterIcon.setColorFilter(color);
    }

    /** A scan the user asked for: the fresh list replays the entrance animation. */
    private void scanNow() {
        if (repo.scanning || repo.attacking || repo.capturing || repo.harvestingPmkid
                || repo.walking || repo.autoAttacking) {
            return;
        }
        adapter.animateNextSubmit();
        repo.triggerScan(true);
    }

    @Override
    public void onState() {
        render();
    }

    private void render() {
        if (b == null) {
            return;
        }
        List<Data.AccessPoint> accessPoints = repo.accessPoints;

        b.subtitleText.setText(accessPoints.isEmpty()
                ? getString(R.string.scan_count_zero)
                : getString(R.string.scan_count_many, accessPoints.size()));

        Data.UsbAdapter device = repo.currentAdapter();
        paintAdapterBanner(device);

        if (repo.scanning) {
            b.countdownText.setText(R.string.scan_btn_scanning);
        } else if (prefs.autoRefresh() && !accessPoints.isEmpty()) {
            b.countdownText.setText(getString(R.string.scan_next_in, repo.countdown));
        } else {
            b.countdownText.setText("");
        }

        // Every network the radio hears is listed, so an empty list really means
        // an empty scan: the "plug an adapter" state is accurate.
        b.emptyTitle.setText(R.string.scan_empty_title);
        b.emptyBody.setText(R.string.scan_empty_body);

        b.progress.setVisibility(repo.scanning ? View.VISIBLE : View.GONE);
        b.btnScan.setEnabled(!repo.scanning && !repo.attacking && !repo.capturing
                && !repo.harvestingPmkid && !repo.walking && !repo.autoAttacking);
        b.btnScan.setText(repo.scanning ? R.string.scan_btn_scanning : R.string.scan_btn_scan);
        b.btnAuto.setAlpha(repo.autoAttacking ? 0.5f : 1f);
        String autoStatus = repo.autoStatus == null ? "" : repo.autoStatus.trim();
        boolean showAutoStatus = !autoStatus.isEmpty();
        b.autoStatus.setVisibility(showAutoStatus ? View.VISIBLE : View.GONE);
        if (showAutoStatus) {
            b.autoStatus.setText(autoStatus);
        }

        PixieError error = repo.error;
        boolean showError = error != null && !repo.scanning;
        b.emptyState.setVisibility(
                !repo.scanning && !showError && accessPoints.isEmpty() ? View.VISIBLE : View.GONE);
        b.errorCard.setVisibility(showError ? View.VISIBLE : View.GONE);
        if (showError) {
            b.errorMessage.setText(error.kind == PixieError.Kind.NO_BEACONS
                    ? getString(R.string.err_no_beacons, error.rxFrames)
                    : getString(error.messageRes()));
            String details = error.technicalDetail();
            b.errorDetails.setText(details);
            b.errorDetails.setVisibility(details.isEmpty() ? View.GONE : View.VISIBLE);
        }

        adapter.submit(accessPoints);
        applyKeepScreenOn();
    }

    private void applyKeepScreenOn() {
        if (prefs.keepScreenOn()) {
            getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        } else {
            getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        }
    }
}
