package ma.pixiedust.app.ui;

import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.graphics.Typeface;
import android.provider.OpenableColumns;
import android.text.TextUtils;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.widget.TextViewCompat;

import com.google.android.material.card.MaterialCardView;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.text.DateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import ma.pixiedust.app.PixieApp;
import ma.pixiedust.app.R;
import ma.pixiedust.app.core.HistoryStore;
import ma.pixiedust.app.core.Repo;
import ma.pixiedust.app.core.Wifit3Import;
import ma.pixiedust.app.databinding.ActivityHistoryBinding;

/** Private on-device record of verified captures and recovered credentials. */
public class HistoryActivity extends AppCompatActivity {

    private static final int MAX_TEXT_BYTES = 4 * 1024 * 1024;
    private static final int MAX_BINARY_BYTES = 32 * 1024 * 1024;
    private static final int MAX_ZIP_ENTRIES = 2000;

    private ActivityHistoryBinding b;
    private Repo repo;
    private HistoryStore history;
    private boolean pixieTab;
    private boolean importing;
    private ActivityResultLauncher<String[]> pickImport;
    private final ExecutorService io = Executors.newSingleThreadExecutor(r -> {
        Thread thread = new Thread(r, "history-import");
        thread.setDaemon(true);
        return thread;
    });

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        b = ActivityHistoryBinding.inflate(getLayoutInflater());
        setContentView(b.getRoot());
        Ui.paintSystemBars(this);
        repo = PixieApp.from(this).repo();
        history = repo.history();

        pickImport = registerForActivityResult(
                new ActivityResultContracts.OpenMultipleDocuments(),
                uris -> {
                    if (uris != null && !uris.isEmpty()) {
                        importFiles(uris);
                    }
                });

        b.btnBack.setOnClickListener(v -> finish());
        b.btnImport.setOnClickListener(v -> {
            if (!importing) {
                pickImport.launch(new String[]{"*/*"});
            }
        });
        b.btnClear.setOnClickListener(v -> confirmClear());
        b.tabHandshake.setOnClickListener(v -> selectTab(false));
        b.tabPixie.setOnClickListener(v -> selectTab(true));
        render();
        if (getIntent() != null && getIntent().getBooleanExtra("auto_import", false)) {
            b.getRoot().post(() -> {
                if (!importing && pickImport != null) {
                    pickImport.launch(new String[]{"*/*"});
                }
            });
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        render();
    }

    @Override
    protected void onDestroy() {
        io.shutdownNow();
        super.onDestroy();
    }

    // ------------------------------------------------------------ wifit3 import

    /** Collects one import pass; potfiles/jobs resolve after every capture was indexed. */
    private static final class ImportBatch {
        final Map<String, HistoryStore.Entry> entries = new LinkedHashMap<>();
        final List<byte[]> potfiles = new ArrayList<>();
        final List<byte[]> jobs = new ArrayList<>();
        final Wifit3Import.CaptureIndex captures = new Wifit3Import.CaptureIndex();

        void add(HistoryStore.Entry entry) {
            if (entry == null) {
                return;
            }
            String key = entry.type + "|" + upper(entry.bssid) + "|" + entry.pin
                    + "|" + entry.psk + "|" + entry.path;
            if (!entries.containsKey(key)) {
                entries.put(key, entry);
            }
        }

        void resolveDeferred() {
            for (byte[] data : potfiles) {
                for (HistoryStore.Entry entry : Wifit3Import.parsePotfile(data, captures)) {
                    add(entry);
                }
            }
            for (byte[] data : jobs) {
                for (HistoryStore.Entry entry : Wifit3Import.parseJobs(data, captures)) {
                    add(entry);
                }
            }
        }

        private static String upper(String value) {
            return value == null ? "" : value.toUpperCase(Locale.US);
        }
    }

    private void importFiles(List<Uri> uris) {
        if (importing) {
            return;
        }
        importing = true;
        b.btnImport.setEnabled(false);
        b.btnImport.setText(R.string.history_importing);
        io.execute(() -> {
            ImportBatch batch = new ImportBatch();
            boolean readError = false;
            for (Uri uri : uris) {
                String name = displayName(uri);
                try (InputStream raw = getContentResolver().openInputStream(uri)) {
                    if (raw == null) {
                        readError = true;
                        continue;
                    }
                    BufferedInputStream in = new BufferedInputStream(raw);
                    in.mark(4);
                    int b0 = in.read();
                    int b1 = in.read();
                    in.reset();
                    boolean zip = name.toLowerCase(Locale.US).endsWith(".zip")
                            || (b0 == 'P' && b1 == 'K');
                    if (zip) {
                        readZip(in, batch);
                    } else {
                        byte[] data = readBytes(in, MAX_BINARY_BYTES);
                        if (data == null) {
                            readError = true;
                        } else {
                            processFile(name, data, batch);
                        }
                    }
                } catch (Exception e) {
                    readError = true;
                }
            }
            batch.resolveDeferred();
            int credentials = 0;
            int captures = 0;
            for (HistoryStore.Entry entry : batch.entries.values()) {
                history.add(entry);
                if (entry.isHandshake()) {
                    captures++;
                } else {
                    credentials++;
                }
            }
            final int count = batch.entries.size();
            final int credentialCount = credentials;
            final int captureCount = captures;
            final boolean error = readError;
            runOnUiThread(() -> finishImport(count, credentialCount, captureCount, error));
        });
    }

    private void processFile(String name, byte[] data, ImportBatch batch) {
        String lower = baseName(name).toLowerCase(Locale.US);
        if (lower.endsWith(".potfile")) {
            batch.potfiles.add(data);
            return;
        }
        if ("jobs.json".equals(lower)) {
            batch.jobs.add(data);
            return;
        }
        if (lower.endsWith(".run")) {
            batch.add(Wifit3Import.parseRun(name, data));
            return;
        }
        Wifit3Import.ImportedFile imported = Wifit3Import.parseFile(name, data);
        if (imported == null) {
            return;
        }
        if (imported.credential != null) {
            batch.add(imported.credential);
        }
        if (imported.capture != null) {
            String path = "";
            if (imported.captureBytes != null) {
                path = repo.publishBytes(imported.captureName, imported.captureBytes,
                        "application/vnd.tcpdump.pcap", "wifit3");
            } else if (imported.captureText != null) {
                path = repo.publishText(imported.captureName, imported.captureText,
                        "application/octet-stream", "wifit3");
            }
            imported.capture.path = path == null || path.isEmpty()
                    ? imported.captureName : path;
            batch.captures.remember(imported.capture);
            batch.add(imported.capture);
        }
    }

    private static String baseName(String name) {
        if (name == null) {
            return "";
        }
        String value = name.replace('\\', '/');
        int slash = value.lastIndexOf('/');
        return slash >= 0 ? value.substring(slash + 1) : value;
    }

    private void readZip(InputStream stream, ImportBatch batch) {
        ZipInputStream zip = new ZipInputStream(stream);
        int entries = 0;
        while (entries < MAX_ZIP_ENTRIES) {
            try {
                ZipEntry entry = zip.getNextEntry();
                if (entry == null) {
                    break;
                }
                entries++;
                if (entry.isDirectory()) {
                    continue;
                }
                String name = entry.getName() == null ? "" : entry.getName();
                String base = baseName(name).toLowerCase(Locale.US);
                boolean text = base.endsWith(".txt") || base.endsWith(".log")
                        || base.endsWith(".potfile") || base.endsWith(".run")
                        || "jobs.json".equals(base);
                boolean binary = base.endsWith(".pcap") || base.endsWith(".pcapng")
                        || base.endsWith(".cap") || base.endsWith(".hc22000");
                if (!text && !binary) {
                    continue;
                }
                byte[] data = readBytes(zip, binary ? MAX_BINARY_BYTES : MAX_TEXT_BYTES);
                if (data == null) {
                    continue;
                }
                processFile(name, data, batch);
            } catch (Exception e) {
                break;
            }
        }
    }

    private void finishImport(int count, int credentials, int captures, boolean error) {
        importing = false;
        if (b == null || isFinishing() || isDestroyed()) {
            return;
        }
        b.btnImport.setText(R.string.history_import);
        b.btnImport.setEnabled(true);
        if (count > 0) {
            pixieTab = credentials > 0 || captures == 0;
            Ui.toast(this, getString(R.string.history_import_done, count));
        } else if (error) {
            Ui.toast(this, R.string.history_import_failed);
        } else {
            Ui.toast(this, R.string.history_import_none);
        }
        render();
    }

    private String displayName(Uri uri) {
        try (Cursor c = getContentResolver().query(uri,
                new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (c != null && c.moveToFirst()) {
                int index = c.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (index >= 0) {
                    String name = c.getString(index);
                    if (name != null && !name.trim().isEmpty()) {
                        return name;
                    }
                }
            }
        } catch (Exception ignored) {
            // Fall back to the URI's last segment.
        }
        String last = uri.getLastPathSegment();
        return last == null ? "" : last;
    }

    private static byte[] readBytes(InputStream in, int maxBytes) {
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[16 * 1024];
            int total = 0;
            int read;
            while ((read = in.read(buffer)) != -1) {
                total += read;
                if (total > maxBytes) {
                    return null;
                }
                out.write(buffer, 0, read);
            }
            return out.toByteArray();
        } catch (Exception e) {
            return null;
        }
    }

    private void selectTab(boolean pixie) {
        if (pixieTab == pixie) {
            return;
        }
        pixieTab = pixie;
        render();
    }

    private void confirmClear() {
        if (visible(history.all()).isEmpty()) {
            return;
        }
        new MaterialAlertDialogBuilder(this)
                .setTitle(pixieTab
                        ? R.string.history_clear_pixie_confirm : R.string.history_clear_confirm)
                .setMessage(R.string.history_clear_body)
                .setNegativeButton(R.string.generic_cancel, null)
                .setPositiveButton(R.string.history_clear, (dialog, which) -> {
                    history.clear(pixieTab
                            ? HistoryStore.TYPE_CREDENTIALS : HistoryStore.TYPE_HANDSHAKE);
                    render();
                })
                .show();
    }

    private List<HistoryStore.Entry> visible(List<HistoryStore.Entry> all) {
        List<HistoryStore.Entry> out = new ArrayList<>();
        for (HistoryStore.Entry entry : all) {
            if (entry.isHandshake() != pixieTab) {
                out.add(entry);
            }
        }
        return out;
    }

    private void render() {
        if (b == null) {
            return;
        }
        List<HistoryStore.Entry> all = history.all();
        int handshakes = 0;
        for (HistoryStore.Entry entry : all) {
            if (entry.isHandshake()) {
                handshakes++;
            }
        }
        int pixie = all.size() - handshakes;

        b.tabHandshake.setText(getString(R.string.history_tab_handshake, handshakes));
        b.tabPixie.setText(getString(R.string.history_tab_pixie, pixie));
        paintTab(b.tabHandshake, !pixieTab);
        paintTab(b.tabPixie, pixieTab);

        List<HistoryStore.Entry> entries = visible(all);
        b.entries.removeAllViews();
        boolean empty = entries.isEmpty();
        b.emptyState.setVisibility(empty ? View.VISIBLE : View.GONE);
        b.emptyTitle.setText(pixieTab
                ? R.string.history_empty_pixie_title : R.string.history_empty_title);
        b.emptyBody.setText(pixieTab
                ? R.string.history_empty_pixie_body : R.string.history_empty_body);
        b.btnClear.setEnabled(!empty);
        b.entries.setVisibility(empty ? View.GONE : View.VISIBLE);
        for (HistoryStore.Entry entry : entries) {
            b.entries.addView(createEntry(entry));
        }
    }

    private void paintTab(TextView tab, boolean selected) {
        tab.setBackgroundResource(selected ? R.drawable.bg_pill_green : R.drawable.bg_pill_soft);
        tab.setTextColor(getColor(selected ? R.color.green : R.color.ink_soft));
        tab.setTypeface(null, selected ? Typeface.BOLD : Typeface.NORMAL);
    }

    private View createEntry(HistoryStore.Entry entry) {
        MaterialCardView card = new MaterialCardView(this);
        LinearLayout.LayoutParams cardParams = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        cardParams.bottomMargin = (int) Ui.dp(this, 10f);
        card.setLayoutParams(cardParams);
        card.setRadius(Ui.dp(this, 16f));
        card.setCardElevation(0f);
        card.setStrokeWidth((int) Ui.dp(this, 1f));
        card.setStrokeColor(getColor(R.color.line));
        card.setCardBackgroundColor(getColor(R.color.surface));
        card.setContentPadding((int) Ui.dp(this, 16f), (int) Ui.dp(this, 14f),
                (int) Ui.dp(this, 16f), (int) Ui.dp(this, 14f));

        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        card.addView(content);

        boolean imported = entry.isImported();
        int typeRes;
        if (entry.isHandshake()) {
            typeRes = imported
                    ? R.string.history_type_handshake_imported : R.string.history_type_handshake;
        } else {
            typeRes = imported
                    ? R.string.history_type_imported : R.string.history_type_credentials;
        }
        TextView type = text(getString(typeRes), R.style.TextAppearance_PixieDust_Caption);
        type.setTextColor(getColor(imported ? R.color.green : R.color.indigo));
        content.addView(type);

        String name = entry.ssid == null || entry.ssid.trim().isEmpty()
                ? entry.bssid : entry.ssid;
        TextView title = text(name, R.style.TextAppearance_PixieDust_Title);
        title.setTextIsSelectable(true);
        content.addView(title);

        TextView network = text(entry.bssid, R.style.TextAppearance_PixieDust_Mono);
        network.setTextIsSelectable(true);
        content.addView(network);

        String manufacturer = joinNonEmpty(entry.vendor, entry.model);
        if (!manufacturer.isEmpty()) {
            content.addView(text(manufacturer, R.style.TextAppearance_PixieDust_Caption));
        }
        if (entry.channel > 0) {
            content.addView(text(getString(R.string.scan_ch, entry.channel),
                    R.style.TextAppearance_PixieDust_Caption));
        }
        content.addView(text(DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT)
                        .format(new Date(entry.timestamp)),
                R.style.TextAppearance_PixieDust_Caption));

        if (entry.isHandshake()) {
            content.addView(text(getString(R.string.history_meta, entry.frames, entry.clients),
                    R.style.TextAppearance_PixieDust_Caption));
            if (!TextUtils.isEmpty(entry.path)) {
                TextView file = text(getString(R.string.history_path, entry.path),
                        R.style.TextAppearance_PixieDust_Mono);
                file.setTextIsSelectable(true);
                file.setOnClickListener(v -> Ui.copy(this, entry.path, R.string.history_copied));
                content.addView(file);
            }
        } else {
            // Each recovered value is a separate copy affordance; no empty credential row.
            if (!TextUtils.isEmpty(entry.pin)) {
                TextView pin = text(getString(R.string.history_pin, entry.pin),
                        R.style.TextAppearance_PixieDust_Mono);
                pin.setTextIsSelectable(true);
                pin.setOnClickListener(v -> Ui.copy(this, entry.pin, R.string.history_copied));
                content.addView(pin);
            }
            if (!TextUtils.isEmpty(entry.psk)) {
                TextView psk = text(getString(R.string.history_psk, entry.psk),
                        R.style.TextAppearance_PixieDust_Mono);
                psk.setTextIsSelectable(true);
                psk.setOnClickListener(v -> Ui.copy(this, entry.psk, R.string.history_copied));
                content.addView(psk);
            }
        }
        return card;
    }

    private TextView text(CharSequence value, int appearance) {
        TextView view = new TextView(this);
        TextViewCompat.setTextAppearance(view, appearance);
        view.setText(value);
        view.setTextDirection(View.TEXT_DIRECTION_FIRST_STRONG);
        view.setPadding(0, (int) Ui.dp(this, 2f), 0, (int) Ui.dp(this, 2f));
        return view;
    }

    private static String joinNonEmpty(String first, String second) {
        String a = first == null ? "" : first.trim();
        String b = second == null ? "" : second.trim();
        if (a.isEmpty()) return b;
        if (b.isEmpty() || a.equalsIgnoreCase(b)) return a;
        return a + " · " + b;
    }
}
