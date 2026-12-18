package ma.pixiedust.app.core;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Parses wifit3 capture files (credentials, handshakes, PMKIDs, pcaps) for History import. */
public final class Wifit3Import {

    private static final Pattern SSID = Pattern.compile("^SSID:[ \\t]*([^\\r\\n]*)$", Pattern.MULTILINE);
    private static final Pattern BSSID = Pattern.compile("^BSSID:[ \\t]*([^\\r\\n]*)$", Pattern.MULTILINE);
    private static final Pattern PSK = Pattern.compile("^PSK:[ \\t]*([^\\r\\n]*)$", Pattern.MULTILINE);
    private static final Pattern PIN = Pattern.compile("^PIN:[ \\t]*([^\\r\\n]*)$", Pattern.MULTILINE);
    private static final Pattern WEP_HEX = Pattern.compile(
            "^WEP key \\(hex\\):[ \\t]*([0-9a-fA-F]+)", Pattern.MULTILINE);
    private static final Pattern WEP_ASCII = Pattern.compile(
            "^WEP key \\(ASCII\\):[ \\t]*\"?([^\"\\r\\n]*)\"?", Pattern.MULTILINE);
    private static final Pattern VALID_BSSID = Pattern.compile(
            "^[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}$");
    private static final Pattern CREDENTIAL_NAME = Pattern.compile(
            "^(.+)_([0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5})_(\\d+)_"
                    + "(wps_pin|wps_pbc|wpa_psk|wep_key)\\.txt$",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern CAPTURE_NAME = Pattern.compile(
            "^(.+)_([0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5})_(\\d+)_"
                    + "(handshake|pmkid)\\.(pcap|pcapng|cap|hc22000)$",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern AGGREGATE_HC = Pattern.compile(
            "^(.+)_([0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5})\\.hc22000$",
            Pattern.CASE_INSENSITIVE);

    private Wifit3Import() {
    }

    /** One wifit3 file may contain a credential result or a capture (never both). */
    public static final class ImportedFile {
        public HistoryStore.Entry credential;
        public HistoryStore.Entry capture;
        public String captureName = "";
        public String captureText = "";
        public byte[] captureBytes;
    }

    public static HistoryStore.Entry parse(String fileName, String text) {
        return parseCredential(fileName, text);
    }

    public static ImportedFile parseFile(String fileName, byte[] data) {
        if (data == null || data.length == 0) {
            return null;
        }
        String base = baseName(fileName);
        String lower = base.toLowerCase(Locale.US);
        ImportedFile out = new ImportedFile();
        if (lower.endsWith(".txt")) {
            String text = new String(data, StandardCharsets.UTF_8);
            HistoryStore.Entry entry = parseCredential(base, text);
            if (entry == null) {
                return null;
            }
            out.credential = entry;
            return out;
        }
        if (lower.endsWith(".hc22000")) {
            String text = new String(data, StandardCharsets.UTF_8);
            HistoryStore.Entry entry = parseCapture(base, text);
            if (entry == null) {
                return null;
            }
            out.capture = entry;
            out.captureName = base;
            out.captureText = text;
            return out;
        }
        if (lower.endsWith(".pcap") || lower.endsWith(".pcapng") || lower.endsWith(".cap")) {
            HistoryStore.Entry entry = parseCapture(base, null);
            if (entry == null) {
                return null;
            }
            out.capture = entry;
            out.captureName = base;
            out.captureBytes = data;
            return out;
        }
        return null;
    }

    public static HistoryStore.Entry parseCredential(String fileName, String text) {
        if (text == null || text.trim().isEmpty()) {
            return null;
        }
        String base = baseName(fileName);
        Matcher fileMatch = CREDENTIAL_NAME.matcher(base == null ? "" : base);
        boolean named = fileMatch.matches();
        String nameSsid = named ? fileMatch.group(1) : "";
        String nameBssid = named ? fileMatch.group(2) : "";
        String kind = named ? fileMatch.group(4).toLowerCase(Locale.US) : "";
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
        String wepHex = match(WEP_HEX, text);
        String wepAscii = match(WEP_ASCII, text);
        boolean hasSsidLine = hasLine(SSID, text);
        boolean hasPskLine = hasLine(PSK, text);
        boolean hasPinLine = hasLine(PIN, text);
        boolean isWep = "wep_key".equals(kind) || wepHex != null || wepAscii != null;
        if (!named && !(hasSsidLine && (hasPskLine || hasPinLine || isWep))) {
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
        if (isWep) {
            String key = "";
            if (wepHex != null && !wepHex.trim().isEmpty()) {
                key = wepHex.trim();
            } else if (wepAscii != null) {
                key = wepAscii;
            } else if (psk != null) {
                key = psk.trim();
            }
            if (key.isEmpty()) {
                return null;
            }
            psk = key;
            pin = "";
        } else {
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

    public static HistoryStore.Entry parseCapture(String fileName, String hc22000Text) {
        String base = baseName(fileName);
        Matcher capture = CAPTURE_NAME.matcher(base == null ? "" : base);
        Matcher aggregate = null;
        if (!capture.matches()) {
            aggregate = AGGREGATE_HC.matcher(base == null ? "" : base);
            if (!aggregate.matches()) {
                return null;
            }
        }
        String ssid;
        String dashedBssid;
        long epoch;
        String kind;
        if (capture.matches()) {
            ssid = capture.group(1);
            dashedBssid = capture.group(2);
            try {
                epoch = Long.parseLong(capture.group(3));
            } catch (Exception e) {
                epoch = 0L;
            }
            kind = capture.group(4).toLowerCase(Locale.US) + "." + capture.group(5).toLowerCase(Locale.US);
        } else {
            ssid = aggregate.group(1);
            dashedBssid = aggregate.group(2);
            epoch = 0L;
            kind = "aggregate.hc22000";
        }
        String bssid = normalizeBssid(dashedBssid);
        if (bssid.isEmpty()) {
            return null;
        }
        int lines = 0;
        if (hc22000Text != null) {
            for (String line : hc22000Text.split("\\r?\\n")) {
                line = line.trim();
                if (!line.startsWith("WPA*")) {
                    continue;
                }
                lines++;
                String[] parts = line.split("\\*", -1);
                if (parts.length > 5 && !parts[5].isEmpty() && parts[5].length() % 2 == 0) {
                    try {
                        byte[] bytes = hexBytes(parts[5]);
                        if (bytes != null) {
                            String decoded = new String(bytes, StandardCharsets.UTF_8).trim();
                            if (!decoded.isEmpty() && !decoded.contains("\u0000")) {
                                ssid = decoded;
                            }
                        }
                    } catch (Exception ignored) {
                        // keep filename SSID
                    }
                }
                break;
            }
        }
        if (lines == 0 && hc22000Text != null && kind.startsWith("aggregate")) {
            lines = 1;
        }
        HistoryStore.Entry entry = new HistoryStore.Entry();
        entry.type = HistoryStore.TYPE_HANDSHAKE;
        entry.ssid = ssid == null ? "" : ssid;
        entry.bssid = bssid;
        entry.source = HistoryStore.SOURCE_WIFIT3;
        entry.complete = true;
        entry.frames = lines;
        entry.clients = 0;
        entry.timestamp = epoch > 0L ? epoch * 1000L : System.currentTimeMillis();
        return entry;
    }

    private static byte[] hexBytes(String value) {
        if (value == null || (value.length() & 1) != 0) {
            return null;
        }
        byte[] out = new byte[value.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(value.charAt(i * 2), 16);
            int lo = Character.digit(value.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) {
                return null;
            }
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    private static String normalizeBssid(String raw) {
        if (raw == null) {
            return "";
        }
        if (!VALID_BSSID.matcher(raw.trim()).matches()) {
            return "";
        }
        return raw.trim().replace('-', ':').toUpperCase(Locale.US);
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
