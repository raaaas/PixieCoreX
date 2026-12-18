package ma.pixiedust.app.ui;

import android.app.Activity;
import android.content.Intent;
import android.view.View;

import com.google.android.material.bottomsheet.BottomSheetDialog;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import ma.pixiedust.app.PixieApp;
import ma.pixiedust.app.R;
import ma.pixiedust.app.core.Data;
import ma.pixiedust.app.core.HistoryStore;
import ma.pixiedust.app.core.Prefs;
import ma.pixiedust.app.databinding.SheetNetworkBinding;

/** Small panel shown when a network is tapped: details + the three operations. */
public final class NetworkSheet {

    public static void show(Activity activity, Data.AccessPoint ap) {
        BottomSheetDialog dialog = new BottomSheetDialog(activity);
        SheetNetworkBinding b = SheetNetworkBinding.inflate(activity.getLayoutInflater());
        dialog.setContentView(b.getRoot());

        b.sheetSsid.setText(ap.displayName(activity.getString(R.string.scan_hidden)));
        b.sheetBssid.setText(ap.bssid);
        String vendor = ap.vendor == null ? "" : ap.vendor.trim();
        String model = ap.model == null ? "" : ap.model.trim();
        String device = vendor.isEmpty()
                ? activity.getString(R.string.result_vendor_unknown)
                : vendor;
        if (!model.isEmpty()) {
            device = activity.getString(R.string.device_vendor_model, device, model);
        }
        b.sheetVendor.setText(device);

        b.sheetType.setText(ap.encryption.isEmpty() ? "—" : ap.encryption);
        b.sheetChannel.setText(activity.getString(R.string.scan_ch, ap.channel));
        b.sheetWps.setText(ap.wps
                ? activity.getString(R.string.details_wps_on, ap.wpsVersion)
                : "WPS ✕");
        b.sheetClients.setText(ap.clients > 0
                ? activity.getString(R.string.details_clients, ap.clients)
                : activity.getString(R.string.details_clients_none));

        boolean capturable = ap.channel >= 1 && ap.channel <= 14;
        b.cardSheetCapture.setEnabled(capturable);
        b.cardSheetCapture.setAlpha(capturable ? 1f : 0.45f);
        b.cardSheetCapture.setOnClickListener(v -> {
            if (!capturable) {
                return;
            }
            dialog.dismiss();
            HandshakeActivity.start(activity, ap);
        });

        HistoryStore.Entry saved = PixieApp.from(activity).repo().history()
                .knownCredential(ap.bssid);
        if (saved != null) {
            boolean hasPin = saved.pin != null && !saved.pin.trim().isEmpty();
            boolean hasPsk = saved.psk != null && !saved.psk.trim().isEmpty();
            b.cardSheetSaved.setVisibility(View.VISIBLE);
            b.savedTitle.setText(saved.isImported()
                    ? R.string.sheet_saved_imported : R.string.sheet_saved_title);
            b.savedPin.setVisibility(hasPin ? View.VISIBLE : View.GONE);
            if (hasPin) {
                b.savedPin.setText(activity.getString(R.string.history_pin, saved.pin));
                b.savedPin.setOnClickListener(v ->
                        Ui.copy(activity, saved.pin, R.string.history_copied));
            }
            b.savedPsk.setVisibility(hasPsk ? View.VISIBLE : View.GONE);
            if (hasPsk) {
                b.savedPsk.setText(activity.getString(R.string.history_psk, saved.psk));
                b.savedPsk.setOnClickListener(v ->
                        Ui.copy(activity, saved.psk, R.string.history_copied));
            }
            b.cardSheetAttack.setVisibility(View.GONE);
        } else {
            b.cardSheetSaved.setVisibility(View.GONE);
            boolean attackable = ap.canAttack();
            b.cardSheetAttack.setEnabled(attackable);
            b.cardSheetAttack.setAlpha(attackable ? 1f : 0.45f);
            b.cardSheetAttack.setOnClickListener(v -> {
                if (!attackable) {
                    Ui.toast(activity, R.string.details_blocked_no_wps);
                    return;
                }
                dialog.dismiss();
                confirmAttack(activity, ap);
            });
        }

        boolean pmkidable = ap.canPmkid();
        b.cardSheetPmkid.setEnabled(pmkidable);
        b.cardSheetPmkid.setAlpha(pmkidable ? 1f : 0.45f);
        b.cardSheetPmkid.setOnClickListener(v -> {
            if (!pmkidable) {
                Ui.toast(activity, R.string.pmkid_blocked);
                return;
            }
            dialog.dismiss();
            PmkidActivity.start(activity, ap);
        });

        String enc = ap.encryption == null ? "" : ap.encryption.trim().toUpperCase(java.util.Locale.US);
        boolean openNetwork = enc.isEmpty() || enc.equals("OPEN") || enc.equals("NONE");
        String knownPassword = saved != null && saved.psk != null ? saved.psk.trim() : "";
        if (knownPassword.isEmpty()) {
            knownPassword = PixieApp.from(activity).repo().history()
                    .knownPassword(ap.bssid).trim();
        }
        boolean lanScanEnabled = openNetwork || !knownPassword.isEmpty();
        b.cardSheetLan.setEnabled(lanScanEnabled);
        b.cardSheetLan.setAlpha(lanScanEnabled ? 1f : 0.45f);
        b.lanScanSub.setText(lanScanEnabled
                ? R.string.sheet_lan_scan_sub : R.string.sheet_lan_scan_locked);
        b.cardSheetLan.setOnClickListener(v -> {
            if (!lanScanEnabled) {
                return;
            }
            dialog.dismiss();
            Intent intent = new Intent(activity, NetworkMapActivity.class);
            Ui.putAp(intent, ap);
            intent.putExtra("auto_scan", true);
            activity.startActivity(intent);
        });

        boolean channelOk = ap.channel >= 1 && ap.channel <= 14;
        wireOption(b.cardAuditPbc, channelOk && ap.wps && !ap.isHidden(),
                () -> openAudit(activity, dialog, ap, "pbc"));
        wireOption(b.cardAuditDecloak, channelOk && ap.isHidden(),
                () -> openAudit(activity, dialog, ap, "decloak"));
        wireOption(b.cardAuditEvilTwin, !ap.isHidden(),
                () -> openAudit(activity, dialog, ap, "eviltwin"));

        b.btnSheetClose.setOnClickListener(v -> dialog.dismiss());
        dialog.show();
    }

    private static void openAudit(Activity activity, BottomSheetDialog dialog,
                                  Data.AccessPoint ap, String tool) {
        dialog.dismiss();
        AuditActivity.start(activity, ap, tool);
    }

    /** A separate audit entry: dimmed and inert when the AP cannot run it. */
    private static void wireOption(View card, boolean enabled, Runnable action) {
        card.setEnabled(enabled);
        card.setAlpha(enabled ? 1f : 0.45f);
        card.setOnClickListener(v -> {
            if (enabled) {
                action.run();
            }
        });
    }

    /**
     * The only screen between a tap and the radio: the consent text. Agreeing
     * starts the single attempt straight away, there is no plan page any more.
     */
    private static void confirmAttack(Activity activity, Data.AccessPoint ap) {
        String message = activity.getString(R.string.details_consent_body,
                ap.displayName(activity.getString(R.string.scan_hidden)));
        if (ap.locked) {
            message = message + "\n\n" + activity.getString(R.string.details_consent_locked);
        }
        new MaterialAlertDialogBuilder(activity)
                .setTitle(R.string.details_consent_title)
                .setMessage(message)
                .setNegativeButton(R.string.generic_cancel, null)
                .setPositiveButton(R.string.details_consent_start,
                        (dialog, which) -> startAttack(activity, ap))
                .show();
    }

    private static void startAttack(Activity activity, Data.AccessPoint ap) {
        Prefs prefs = PixieApp.from(activity).prefs();
        Intent intent = new Intent(activity, AttackActivity.class);
        Ui.putAp(intent, ap);
        intent.putExtra("deep", prefs.deepMode());
        intent.putExtra("verify", prefs.liveVerify());
        activity.startActivity(intent);
    }
}
