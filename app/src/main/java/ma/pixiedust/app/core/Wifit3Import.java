package ma.pixiedust.app.core;

import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Parses wifit3 `_wps_pin.txt` and `_wps_pbc.txt` capture files for History import. */
public final class Wifit3Import {

    private static final Pattern SSID = Pattern.compile("^SSID:[ \\t]*([^\\r\\n]*)$", Pattern.MULTILINE);
    private static final Pattern BSSID = Pattern.compile("^BSSID:[ \\t]*([^\\r\\n]*)$", Pattern.MULTILINE);
    private static final Pattern PSK = Pattern.compile("^PSK:[ \\t]*([^\\r\\n]*)$", Pattern.MULTILINE);
    private static final Pattern PIN = Pattern.compile("^PIN:[ \\t]*([^\\r\\n]*)$", Pattern.MULTILINE);
    private static final Pattern VALID_BSSID = Pattern.compile(
            "^[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}$");
    private static final Pattern FILENAME = Pattern.compile(
            "^(.+)_([0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5})_(\\d+)_(wps_pin|wps_pbc)\\.txt$",
            Pattern.CASE_INSENSITIVE);

    private Wifit3Import() {
    }

    public static boolean isWpsResultName(String name) {
        if (name == null) {
            return false;
        }
        String base = baseName(name);
        return FILENAME.matcher(base).matches();
    }

    public static HistoryStore.Entry parse(String fileName, String text) {
        if (text == null || text.trim().isEmpty()) {
            return null;
        }
        String base = baseName(fileName);
        Matcher fileMatch = FILENAME.matcher(base == null ? "" : base);
        boolean named = fileMatch.matches();
        String nameSsid = named ? fileMatch.group(1) : "";
        String nameBssid = named ? fileMatch.group(2) : "";
        long nameEpoch = 0L;
        if (named) {
            try {
                nameEpoch = Long.parseLong(fileMatch.group(3));
            } catch (Exception ignored) {
                nameEpoch = 0L;
            }
        }

        String ssid = match(SSID, text);
        String bssidRaw = match(BSSID, text);
        String psk = match(PSK, text);
        String pin = match(PIN, text);
        boolean hasSsidLine = hasLine(SSID, text);
        boolean hasPskLine = hasLine(PSK, text);
        boolean hasPinLine = hasLine(PIN, text);
        if (!named && !(hasSsidLine && (hasPskLine || hasPinLine))) {
            return null;
        }
        if (ssid == null) {
            ssid = nameSsid;
        }
        ssid = ssid.trim();
        if (ssid.isEmpty() && !nameSsid.trim().isEmpty()) {
            ssid = nameSsid.trim();
        }
        if (bssidRaw == null || bssidRaw.trim().isEmpty()) {
            bssidRaw = nameBssid;
        }
        String bssid = normalizeBssid(bssidRaw);
        if (bssid.isEmpty()) {
            return null;
        }
        if (psk == null) {
            psk = "";
        }
        psk = psk.trim();
        if (pin == null) {
            pin = "";
        }
        pin = pin.trim();
        if ("<empty>".equals(pin)) {
            pin = "";
        }
        if (psk.isEmpty() && pin.isEmpty()) {
            return null;
        }

        HistoryStore.Entry entry = new HistoryStore.Entry();
        entry.type = HistoryStore.TYPE_CREDENTIALS;
        entry.ssid = ssid;
        entry.bssid = bssid;
        entry.pin = pin;
        entry.psk = psk;
        entry.complete = true;
        entry.source = HistoryStore.SOURCE_WIFIT3;
        entry.timestamp = nameEpoch > 0L ? nameEpoch * 1000L : System.currentTimeMillis();
        return entry;
    }

    private static String normalizeBssid(String raw) {
        if (raw == null) {
            return "";
        }
        String value = raw.trim().replace('-', ':').toUpperCase(Locale.US);
        if (!VALID_BSSID.matcher(raw.trim()).matches()) {
            return "";
        }
        return value;
    }

    private static String match(Pattern pattern, String text) {
        Matcher matcher = pattern.matcher(text);
        return matcher.find() ? matcher.group(1) : null;
    }

    private static boolean hasLine(Pattern pattern, String text) {
        return pattern.matcher(text).find();
    }

    private static String baseName(String name) {
        if (name == null) {
            return "";
        }
        String value = name.replace('\\', '/');
        int slash = value.lastIndexOf('/');
        return slash >= 0 ? value.substring(slash + 1) : value;
    }
}
