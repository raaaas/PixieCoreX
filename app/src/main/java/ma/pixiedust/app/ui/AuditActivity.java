package ma.pixiedust.app.ui;

import android.animation.ObjectAnimator;
import android.animation.ValueAnimator;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.os.Bundle;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.view.animation.LinearInterpolator;

import androidx.appcompat.app.AppCompatActivity;
import androidx.core.content.ContextCompat;

import java.util.ArrayList;
import java.util.List;

import ma.pixiedust.app.PixieApp;
import ma.pixiedust.app.R;
import ma.pixiedust.app.core.Data;
import ma.pixiedust.app.core.Repo;
import ma.pixiedust.app.databinding.ActivityAuditBinding;

/**
 * One bounded Wi-Fi check for one network: PBC WPS, revealing a hidden SSID or
 * an evil-twin comparison of the last scan. The screen runs exactly one tool
 * passed by the caller and shows a working state until that single attempt ends.
 */
public class AuditActivity extends AppCompatActivity implements Repo.Listener {

    private static final String EXTRA_TOOL = "audit_tool";
    private static final long RETRY_MS = 900;
    private static final int MAX_RETRIES = 14;

    private ActivityAuditBinding b;
    private Repo repo;
    private Data.AccessPoint ap;
    private String tool = "";
    private boolean pbcSuccessShown;

    /** Waiting for the scan/capture that currently owns the radio to finish. */
    private boolean waiting;
    private int retries;
    private String workingTool = "";
    private ObjectAnimator pulseAnim;
    private ObjectAnimator spinAnim;

    public static void start(android.app.Activity from, Data.AccessPoint ap) {
        start(from, ap, "");
    }

    public static void start(android.app.Activity from, Data.AccessPoint ap, String tool) {
        Intent intent = new Intent(from, AuditActivity.class);
        Ui.putAp(intent, ap);
        if (tool != null && !tool.isEmpty()) {
            intent.putExtra(EXTRA_TOOL, tool);
        }
        from.startActivity(intent);
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        b = ActivityAuditBinding.inflate(getLayoutInflater());
        setContentView(b.getRoot());
        Ui.paintSystemBars(this);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);

        repo = PixieApp.from(this).repo();
        ap = Ui.getAp(getIntent());
        if (ap == null) {
            finish();
            return;
        }
        tool = getIntent().getStringExtra(EXTRA_TOOL);
        if (tool == null) {
            tool = "";
        }
        repo.resetAudit();

        b.titleText.setText(toolTitle(tool));
        b.targetText.setText(getString(R.string.handshake_target,
                ap.displayName(getString(R.string.scan_hidden)), ap.bssid));
        b.btnBack.setOnClickListener(v -> finish());
        b.btnStop.setOnClickListener(v -> repo.cancelAudit());

        renderPosture();
        render();
        if (!tool.isEmpty()) {
            startWhenReady();
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        repo.addListener(this);
        repo.setForeground(true);
        render();
    }

    @Override
    protected void onPause() {
        repo.setForeground(false);
        repo.removeListener(this);
        super.onPause();
    }

    @Override
    protected void onDestroy() {
        stopAnim();
        super.onDestroy();
    }

    @Override
    public void onState() {
        render();
    }

    // --------------------------------------------------------------- one tool

    private String toolTitle(String tool) {
        switch (tool) {
            case "pbc":
                return getString(R.string.audit_pbc);
            case "decloak":
                return getString(R.string.audit_decloak);
            case "eviltwin":
                return getString(R.string.audit_evil_twin);
            default:
                return getString(R.string.audit_title);
        }
    }

    /**
     * Starts the tool once the radio is free. A scan or a capture can still be
     * running when the sheet closes, so the working card is shown and the start
     * is retried instead of failing silently.
     */
    private void startWhenReady() {
        if (isFinishing() || tool.isEmpty() || repo.auditing) {
            return;
        }
        boolean busy = repo.scanning || repo.attacking || repo.capturing
                || repo.harvestingPmkid || repo.walking;
        if (busy) {
            if (retries >= MAX_RETRIES) {
                waiting = false;
                render();
                Ui.toast(this, R.string.audit_busy);
                return;
            }
            retries++;
            waiting = true;
            render();
            b.workingCard.postDelayed(() -> {
                if (!isFinishing()) {
                    startWhenReady();
                }
            }, RETRY_MS);
            return;
        }
        if (!canRun(tool)) {
            return;
        }
        waiting = false;
        runTool(tool);
        render();
    }

    private boolean canRun(String tool) {
        boolean channelOk = ap.channel >= 1 && ap.channel <= 14;
        switch (tool) {
            case "pbc":
                return ap.wps && !ap.isHidden() && channelOk;
            case "decloak":
                return ap.isHidden() && channelOk;
            case "eviltwin":
                return !ap.isHidden();
            default:
                return false;
        }
    }

    private void runTool(String tool) {
        switch (tool) {
            case "pbc":
                pbcSuccessShown = false;
                repo.runPbc(ap);
                break;
            case "decloak":
                repo.runDecloak(ap);
                break;
            case "eviltwin":
                repo.runEvilTwin(ap);
                break;
            default:
                break;
        }
        scrollLog();
    }

    private void showPbcSuccess(String password) {
        if (password == null || password.trim().isEmpty()) {
            return;
        }
        List<SuccessSheet.Row> rows = new ArrayList<>();
        rows.add(new SuccessSheet.Row(
                getString(R.string.audit_pbc_password_label), password, R.color.green));

        List<SuccessSheet.Action> actions = new ArrayList<>();
        actions.add(new SuccessSheet.Action(getString(R.string.generic_close),
                R.color.ink_soft, null));
        actions.add(new SuccessSheet.Action(getString(R.string.audit_pbc_copy),
                R.color.indigo, () -> Ui.copy(this, password, R.string.audit_pbc_copied)));

        SuccessSheet.show(this, getString(R.string.audit_pbc_success_title),
                ap.displayName(getString(R.string.scan_hidden)), rows, actions);
        Ui.vibrateSuccess(this);
    }

    // ------------------------------------------------------------- working ui

    private void setWorking(boolean show, String toolName) {
        if (b == null) {
            return;
        }
        if (!show) {
            if (b.workingCard.getVisibility() != View.VISIBLE) {
                return;
            }
            b.workingCard.setVisibility(View.GONE);
            workingTool = "";
            stopAnim();
            return;
        }
        if (b.workingCard.getVisibility() == View.VISIBLE
                && workingTool.equals(toolName)) {
            return;
        }
        workingTool = toolName;
        bindWorkingIcon(toolName);
        b.workingCard.setVisibility(View.VISIBLE);
        stopAnim();

        pulseAnim = ObjectAnimator.ofFloat(b.workingIcon, View.ALPHA, 1f, 0.3f);
        pulseAnim.setDuration(700);
        pulseAnim.setRepeatCount(ValueAnimator.INFINITE);
        pulseAnim.setRepeatMode(ValueAnimator.REVERSE);
        pulseAnim.start();

        if ("pbc".equals(toolName)) {
            // The PBC icon is a pair of round arrows: spin it while it works.
            spinAnim = ObjectAnimator.ofFloat(b.workingIcon, View.ROTATION, 0f, 360f);
            spinAnim.setDuration(1300);
            spinAnim.setRepeatCount(ValueAnimator.INFINITE);
            spinAnim.setInterpolator(new LinearInterpolator());
            spinAnim.start();
        }
    }

    private void bindWorkingIcon(String toolName) {
        int icon = R.drawable.ic_lock;
        int bg = R.drawable.bg_icon_amber;
        int tint = R.color.amber;
        switch (toolName) {
            case "pbc":
                icon = R.drawable.ic_pbc_wps;
                bg = R.drawable.bg_icon_amber;
                tint = R.color.amber;
                break;
            case "decloak":
                icon = R.drawable.ic_wifi;
                bg = R.drawable.bg_icon_green;
                tint = R.color.green;
                break;
            case "eviltwin":
                icon = R.drawable.ic_evil_twin;
                bg = R.drawable.bg_icon_red;
                // The shared picture is full colour, so it must not be tinted.
                tint = 0;
                break;
            default:
                break;
        }
        b.workingIcon.setImageResource(icon);
        b.workingIconBg.setBackgroundResource(bg);
        // Never use a null/int ternary here: it would unbox to the int overload
        // and throw when the full-colour Evil Twin picture skips the tint.
        if (tint == 0) {
            b.workingIcon.setColorFilter((android.graphics.ColorFilter) null);
        } else {
            b.workingIcon.setColorFilter(ContextCompat.getColor(this, tint));
        }

        // The shared picture carries more detail than a line icon, so it gets
        // a little more room inside the same 40dp badge.
        int iconDp = tint == 0 ? 28 : 20;
        int iconPx = Math.round(iconDp * getResources().getDisplayMetrics().density);
        ViewGroup.LayoutParams lp = b.workingIcon.getLayoutParams();
        if (lp.width != iconPx || lp.height != iconPx) {
            lp.width = iconPx;
            lp.height = iconPx;
            b.workingIcon.setLayoutParams(lp);
        }
    }

    private void stopAnim() {
        if (pulseAnim != null) {
            pulseAnim.cancel();
            pulseAnim = null;
        }
        if (spinAnim != null) {
            spinAnim.cancel();
            spinAnim = null;
        }
        if (b != null) {
            b.workingIcon.setAlpha(1f);
            b.workingIcon.setRotation(0f);
        }
    }

    // ------------------------------------------------------------------ render

    private void renderPosture() {
        String security;
        if (ap.wpa3) {
            security = getString(ap.transition
                    ? R.string.audit_security_transition
                    : R.string.audit_security_wpa3);
        } else {
            security = getString(R.string.audit_security_other,
                    ap.encryption == null || ap.encryption.trim().isEmpty()
                            ? "?"
                            : ap.encryption);
        }

        String pmf;
        if (ap.pmfRequired) {
            pmf = getString(ap.pmfCapable
                    ? R.string.audit_pmf_required
                    : R.string.audit_pmf_invalid);
        } else {
            pmf = getString(ap.pmfCapable
                    ? R.string.audit_pmf_optional
                    : R.string.audit_pmf_disabled);
        }

        StringBuilder text = new StringBuilder();
        text.append(security).append('\n').append(pmf).append('\n');
        if (ap.wps) {
            text.append(getString(R.string.audit_wps_on,
                    ap.wpsVersion == null || ap.wpsVersion.trim().isEmpty()
                            ? "1.0" : ap.wpsVersion)).append('\n');
            text.append(getString(ap.locked
                    ? R.string.audit_locked_yes
                    : R.string.audit_locked_no)).append('\n');
            text.append(getString(ap.pbcActive
                    ? R.string.audit_pbc_open
                    : R.string.audit_pbc_closed));
        } else {
            text.append(getString(R.string.audit_wps_off));
        }
        b.postureText.setText(text);
    }

    private void render() {
        boolean running = repo.auditing;
        boolean mine = running && ap.bssid != null
                && ap.bssid.equalsIgnoreCase(repo.auditBssid);

        b.btnStop.setVisibility(mine ? View.VISIBLE : View.GONE);
        setWorking(mine || waiting, mine ? repo.auditTool : tool);

        renderLog();
        renderResult();
    }

    private void renderLog() {
        List<String> logs = repo.logs;
        b.logText.setText(android.text.TextUtils.join("\n", logs));
        scrollLog();
    }

    private void scrollLog() {
        b.logScroll.post(() -> b.logScroll.fullScroll(View.FOCUS_DOWN));
    }

    private void renderResult() {
        String tool = repo.auditTool;
        boolean mine = ap.bssid != null && ap.bssid.equalsIgnoreCase(repo.auditBssid);
        if (!mine || tool == null || tool.isEmpty()) {
            b.resultCard.setVisibility(View.GONE);
            return;
        }
        if (repo.auditing) {
            b.resultCard.setVisibility(View.GONE);
            return;
        }

        String title = "";
        String pbcPassword = null;
        int iconRes = R.drawable.ic_warning;
        int colorRes = R.color.amber;
        int bgRes = R.color.amber_soft;
        List<String> lines = new java.util.ArrayList<>();
        switch (tool) {
            case "pbc": {
                title = getString(R.string.audit_result_pbc);
                Data.Pbc pbc = repo.pbc;
                if (pbc == null) {
                    lines.add(getString(R.string.audit_pbc_hint));
                } else if (pbc.error != null && !pbc.error.isEmpty()) {
                    iconRes = R.drawable.ic_fail;
                    colorRes = R.color.red;
                    bgRes = R.color.red_soft;
                    lines.add(getString(R.string.audit_result_error, pbc.error));
                } else if (pbc.ok) {
                    iconRes = R.drawable.ic_check;
                    colorRes = R.color.green;
                    bgRes = R.color.green_soft;
                    lines.add(getString(R.string.audit_result_pbc_psk, pbc.psk));
                    if (!pbc.psk.isEmpty() && !pbcSuccessShown) {
                        pbcSuccessShown = true;
                        pbcPassword = pbc.psk;
                    }
                } else {
                    iconRes = R.drawable.ic_fail;
                    colorRes = R.color.red;
                    bgRes = R.color.red_soft;
                    lines.add(getString(R.string.audit_result_pbc_none));
                    if (pbc.detail != null && !pbc.detail.isEmpty()) {
                        lines.add(getString(R.string.audit_result_probe_detail, pbc.detail));
                    }
                }
                break;
            }

            case "decloak": {
                title = getString(R.string.audit_result_decloak);
                Data.Decloak decloak = repo.decloak;
                if (decloak == null) {
                    lines.add(getString(R.string.audit_result_decloak_none));
                } else if (decloak.error != null && !decloak.error.isEmpty()) {
                    iconRes = R.drawable.ic_fail;
                    colorRes = R.color.red;
                    bgRes = R.color.red_soft;
                    lines.add(getString(R.string.audit_result_error, decloak.error));
                } else if (decloak.ok) {
                    iconRes = R.drawable.ic_check;
                    colorRes = R.color.green;
                    bgRes = R.color.green_soft;
                    lines.add(getString(R.string.audit_result_decloak_ok, decloak.ssid));
                } else {
                    iconRes = R.drawable.ic_fail;
                    colorRes = R.color.red;
                    bgRes = R.color.red_soft;
                    lines.add(getString(R.string.audit_result_decloak_none));
                    lines.add(getString(R.string.audit_result_decloak_progress,
                            decloak.sent, decloak.planned));
                }
                break;
            }

            case "eviltwin": {
                title = getString(R.string.audit_result_evil_twin);
                Data.EvilTwin twin = repo.evilTwin;
                if (twin == null) {
                    lines.add(getString(R.string.audit_result_evil_twin_hint));
                } else if (!twin.ok) {
                    iconRes = R.drawable.ic_fail;
                    colorRes = R.color.red;
                    bgRes = R.color.red_soft;
                    lines.add(getString(R.string.audit_result_error, twin.error));
                } else if (twin.aps.isEmpty() || twin.aps.size() < 2) {
                    // No clone found: the check is still a negative result, so
                    // show the red X rather than a green tick.
                    iconRes = R.drawable.ic_fail;
                    colorRes = R.color.red;
                    bgRes = R.color.red_soft;
                    lines.add(getString(R.string.audit_result_evil_twin_none));
                } else {
                    if (twin.downgrade || twin.differentVendor) {
                        iconRes = R.drawable.ic_fail;
                        colorRes = R.color.red;
                        bgRes = R.color.red_soft;
                    }
                    lines.add(getString(R.string.audit_result_evil_twin_count, twin.aps.size()));
                    if (twin.downgrade) {
                        lines.add(getString(R.string.audit_result_evil_twin_weak));
                    }
                    if (twin.differentVendor) {
                        lines.add(getString(R.string.audit_result_evil_twin_vendor));
                    }
                    for (Data.AccessPoint other : twin.aps) {
                        String vendor = other.vendor == null || other.vendor.trim().isEmpty()
                                ? getString(R.string.rogue_unknown)
                                : other.vendor.trim();
                        lines.add(getString(R.string.rogue_line,
                                other.bssid,
                                vendor,
                                other.encryption == null || other.encryption.trim().isEmpty()
                                        ? "OPEN" : other.encryption,
                                other.rssi));
                    }
                }
                break;
            }

            default:
                b.resultCard.setVisibility(View.GONE);
                return;
        }

        b.resultIcon.setVisibility(View.VISIBLE);
        b.resultIcon.setImageResource(iconRes);
        b.resultIcon.setImageTintList(ColorStateList.valueOf(getColor(colorRes)));
        b.resultTitle.setTextColor(getColor(colorRes));
        b.resultCard.setCardBackgroundColor(getColor(bgRes));
        b.resultTitle.setText(title);
        b.resultText.setText(android.text.TextUtils.join("\n", lines));
        b.resultCard.setVisibility(View.VISIBLE);
        if (pbcPassword != null) {
            showPbcSuccess(pbcPassword);
        }
    }
}
