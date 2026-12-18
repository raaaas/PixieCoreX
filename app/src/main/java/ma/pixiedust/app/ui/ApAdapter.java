package ma.pixiedust.app.ui;

import android.content.Context;
import android.graphics.Typeface;
import android.text.SpannableString;
import android.text.Spanned;
import android.text.style.ForegroundColorSpan;
import android.text.style.StyleSpan;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;

import androidx.annotation.NonNull;
import androidx.recyclerview.widget.DiffUtil;
import androidx.recyclerview.widget.RecyclerView;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import ma.pixiedust.app.PixieApp;
import ma.pixiedust.app.R;
import ma.pixiedust.app.core.Data;
import ma.pixiedust.app.core.HistoryStore;
import ma.pixiedust.app.core.KnownModels;
import ma.pixiedust.app.databinding.ItemApBinding;

/** Flat list of access points. The list object only changes after a scan. */
public class ApAdapter extends RecyclerView.Adapter<ApAdapter.VH> {

    public interface OnOpen {
        void onOpen(Data.AccessPoint ap);
    }

    private final OnOpen onOpen;
    private final String hidden;
    private final Context context;
    private final Map<String, HistoryStore.Entry> savedByBssid = new HashMap<>();
    private final Set<String> animated = new HashSet<>();
    private List<Data.AccessPoint> items = Collections.emptyList();
    /** What each row shows now, so an in-place field change still rebinds it. */
    private List<String> signatures = Collections.emptyList();
    private boolean animateNextSubmit;

    public ApAdapter(Context context, OnOpen onOpen) {
        this.context = context.getApplicationContext();
        this.onOpen = onOpen;
        this.hidden = context.getString(R.string.scan_hidden);
        reloadSaved();
    }

    public void refreshSaved() {
        reloadSaved();
        notifyDataSetChanged();
    }

    private void reloadSaved() {
        savedByBssid.clear();
        try {
            List<HistoryStore.Entry> entries = PixieApp.from(context).repo().history().all();
            for (HistoryStore.Entry entry : entries) {
                if (entry == null || entry.isHandshake()
                        || entry.bssid == null || entry.bssid.trim().isEmpty()) {
                    continue;
                }
                boolean hasPsk = entry.psk != null && !entry.psk.trim().isEmpty();
                boolean hasPin = entry.pin != null && !entry.pin.trim().isEmpty();
                if (!hasPsk && !hasPin) {
                    continue;
                }
                String key = entry.bssid.trim().toUpperCase(Locale.US);
                HistoryStore.Entry old = savedByBssid.get(key);
                boolean oldPsk = old != null && old.psk != null && !old.psk.trim().isEmpty();
                if (old == null || (!oldPsk && hasPsk)) {
                    savedByBssid.put(key, entry);
                }
            }
        } catch (Exception ignored) {
            // A broken history cache must not break the scan list.
        }
    }

    /**
     * Makes the next scan result replay the entrance animation on every row.
     * Called only for a scan the user started by hand; the automatic refresh
     * updates rows silently instead of flashing the whole list.
     */
    public void animateNextSubmit() {
        animateNextSubmit = true;
    }

    public void submit(List<Data.AccessPoint> list) {
        if (list == null || list == items) {
            return;
        }
        reloadSaved();
        List<Data.AccessPoint> old = items;
        List<String> oldSignatures = signatures;
        List<String> newSignatures = new ArrayList<>(list.size());
        for (Data.AccessPoint ap : list) {
            newSignatures.add(signature(ap));
        }
        items = list;
        signatures = newSignatures;

        if (animateNextSubmit) {
            animateNextSubmit = false;
            animated.clear();
            notifyDataSetChanged();
            return;
        }

        DiffUtil.DiffResult result = DiffUtil.calculateDiff(new DiffUtil.Callback() {
            @Override
            public int getOldListSize() {
                return old.size();
            }

            @Override
            public int getNewListSize() {
                return list.size();
            }

            @Override
            public boolean areItemsTheSame(int oldPos, int newPos) {
                String a = old.get(oldPos).bssid;
                String b = list.get(newPos).bssid;
                return a == null ? b == null : a.equalsIgnoreCase(b);
            }

            @Override
            public boolean areContentsTheSame(int oldPos, int newPos) {
                return oldSignatures.get(oldPos).equals(newSignatures.get(newPos));
            }
        });
        result.dispatchUpdatesTo(this);
    }

    /** Every field a row draws, so a change is never missed by the diff. */
    private String signature(Data.AccessPoint ap) {
        String key = ap.bssid == null ? "" : ap.bssid.toUpperCase(Locale.US);
        return ap.ssid + '\u0001' + ap.rssi + '\u0001' + ap.channel
                + '\u0001' + ap.encryption + '\u0001' + ap.wps
                + '\u0001' + ap.wpsVersion + '\u0001' + ap.vendor
                + '\u0001' + ap.model + '\u0001' + ap.clients
                + '\u0001' + ap.locked + '\u0001' + savedByBssid.containsKey(key);
    }

    /** The dBm figure takes the bars' colour, so strength reads at a glance. */
    private static CharSequence colourSignal(Context context, String text, String dbm, int rssi) {
        int at = dbm.isEmpty() ? -1 : text.indexOf(dbm);
        if (at < 0) {
            return text;
        }
        int end = at + dbm.length();
        SpannableString styled = new SpannableString(text);
        styled.setSpan(new ForegroundColorSpan(
                        SignalBarsView.colorFor(context, Ui.signalLevel(rssi))),
                at, end, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        styled.setSpan(new StyleSpan(Typeface.BOLD), at, end, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        return styled;
    }

    @Override
    public long getItemId(int position) {
        String bssid = items.get(position).bssid;
        return bssid == null || bssid.isEmpty() ? position : bssid.hashCode();
    }

    @NonNull
    @Override
    public VH onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
        ItemApBinding binding = ItemApBinding.inflate(
                LayoutInflater.from(parent.getContext()), parent, false);
        return new VH(binding);
    }

    @Override
    public void onBindViewHolder(@NonNull VH holder, int position) {
        Data.AccessPoint ap = items.get(position);
        ItemApBinding b = holder.binding;
        Context context = b.getRoot().getContext();

        b.ssidText.setText(ap.displayName(hidden));
        b.signalBars.setRssi(ap.rssi);

        StringBuilder meta = new StringBuilder();
        if (!ap.encryption.isEmpty()) {
            meta.append(ap.encryption).append("  \u00b7  ");
        }
        meta.append(context.getString(R.string.scan_ch, ap.channel))
                .append("  \u00b7  ")
                .append(context.getString(R.string.scan_dbm, ap.rssi));
        if (ap.wps && !ap.wpsVersion.isEmpty()) {
            meta.append("  \u00b7  WPS ").append(ap.wpsVersion);
        }
        b.metaText.setText(colourSignal(context, meta.toString(),
                context.getString(R.string.scan_dbm, ap.rssi), ap.rssi));

        String vendor = ap.vendor == null ? "" : ap.vendor.trim();
        String model = ap.model == null ? "" : ap.model.trim();
        String device = vendor;
        if (!model.isEmpty()) {
            device = vendor.isEmpty()
                    ? model
                    : context.getString(R.string.device_vendor_model, vendor, model);
        }
        if (device.isEmpty()) {
            b.vendorText.setVisibility(View.GONE);
        } else {
            b.vendorText.setVisibility(View.VISIBLE);
            b.vendorText.setText(device);
        }

        // A model from the offline known list: the network name goes green and a
        // small "Pixie" pill sits next to WPS, so the target stands out in a scan.
        boolean pixieModel = KnownModels.matches(context, model);
        String bssidKey = ap.bssid == null ? "" : ap.bssid.toUpperCase(Locale.US);
        boolean recovered = savedByBssid.containsKey(bssidKey);
        b.ssidText.setTextColor(context.getColor(pixieModel || recovered
                ? R.color.green : R.color.ink));
        b.savedPill.setVisibility(recovered ? View.VISIBLE : View.GONE);
        b.pixiePill.setVisibility(pixieModel && ap.wps && !recovered
                ? View.VISIBLE : View.GONE);

        b.wpsPill.setVisibility(ap.wps ? android.view.View.VISIBLE : android.view.View.GONE);
        b.lockPill.setVisibility(ap.locked ? android.view.View.VISIBLE : android.view.View.GONE);

        if (ap.clients > 0) {
            b.clientsPill.setVisibility(View.VISIBLE);
            b.clientsPill.setText(ap.clients == 1
                    ? context.getString(R.string.scan_clients_one)
                    : context.getString(R.string.scan_clients, ap.clients));
        } else {
            b.clientsPill.setVisibility(View.GONE);
        }

        b.getRoot().setOnClickListener(v -> onOpen.onOpen(ap));

        // First appearance of each BSSID: a short fade/rise. Re-binds on scroll
        // reuse the same identity, so they don't re-animate.
        View root = b.getRoot();
        if (animated.add(ap.bssid)) {
            root.setAlpha(0f);
            root.setTranslationY(Ui.dp(context, 8f));
            root.animate()
                    .alpha(1f)
                    .translationY(0f)
                    .setStartDelay(Math.min(position, 7) * 35L)
                    .setDuration(260L)
                    .start();
        } else {
            root.setAlpha(1f);
            root.setTranslationY(0f);
        }
    }

    @Override
    public int getItemCount() {
        return items.size();
    }

    static final class VH extends RecyclerView.ViewHolder {
        final ItemApBinding binding;

        VH(ItemApBinding binding) {
            super(binding.getRoot());
            this.binding = binding;
        }
    }
}
