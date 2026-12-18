package ma.pixiedust.app.core;

import java.util.ArrayList;
import java.util.List;

/**
 * Plain data holders shared by the engine, the repository and the UI.
 * Fields are public on purpose: these are immutable-ish value objects, and
 * getters would only add noise across ~8 screens.
 */
public final class Data {

    private Data() {
    }

    public enum Stage {
        USB(1),
        CAPTURE(2),
        OFFLINE(3),
        VERIFY(4),
        PASSWORD(5),
        DONE(6),
        FAILED(7);

        public final int step;

        Stage(int step) {
            this.step = step;
        }
    }

    public enum DriverMode {
        AUTO,
        MANUAL
    }

    public static final class DriverOverride {
        public DriverMode mode = DriverMode.AUTO;
        public String chipset;
        public String firmwarePath;
        public Integer vid;
        public Integer pid;

        public boolean isManual() {
            return mode == DriverMode.MANUAL || chipset != null || vid != null || pid != null;
        }

        public DriverOverride copy() {
            DriverOverride o = new DriverOverride();
            o.mode = mode;
            o.chipset = chipset;
            o.firmwarePath = firmwarePath;
            o.vid = vid;
            o.pid = pid;
            return o;
        }
    }

    public static final class AccessPoint {
        public String bssid = "";
        public String ssid = "";
        public int channel = 1;
        public int rssi = -70;
        public String encryption = "WPA2";
        public boolean wps = true;
        public String wpsVersion = "1.0";
        public boolean locked;
        public String vendor = "";
        public String model = "";
        /** Unique client MACs seen in data frames during the scan (monitor RX). */
        public int clients;
        /** WPA3/SAE advertised (alone or in transition mode). */
        public boolean wpa3;
        public boolean transition;
        /** 802.11w posture decoded from the RSN capability bits. */
        public boolean pmfCapable;
        public boolean pmfRequired;
        /** True while the AP advertises an active WPS Push-Button window. */
        public boolean pbcActive;

        public boolean isHidden() {
            return ssid.trim().isEmpty();
        }

        /** A usable WPS target: it must advertise WPS, be on 2.4 GHz and have a name. */
        public boolean canAttack() {
            return wps && channel >= 1 && channel <= 14 && !ssid.trim().isEmpty();
        }

        /** A PMKID is an RSN KDE: WPA2-PSK (or a WPA2/WPA3-PSK transition) only. */
        public boolean canPmkid() {
            if (channel < 1 || channel > 14 || isHidden()) {
                return false;
            }
            String e = encryption == null ? "" : encryption.toUpperCase(java.util.Locale.ROOT);
            if (e.isEmpty() || e.equals("OPEN") || e.equals("WEP") || e.equals("UNKNOWN")) {
                return false;
            }
            if (e.equals("WPA") || e.startsWith("WPA-")) {
                return false;   // WPA1 vendor IE: no RSN PMKID
            }
            if (!e.contains("PSK") && !e.contains("WPA2")) {
                return false;
            }
            return !e.contains("EAP") && !e.contains("OWE");
        }

        public String displayName(String hiddenFallback) {
            return isHidden() ? hiddenFallback : ssid;
        }
    }

    public static final class ScanOutcome {
        public List<AccessPoint> aps = new ArrayList<>();
        public List<Client> clients = new ArrayList<>();
        public int rxFrames;
        public int rxBursts;
        public int beaconCount;
        public int callbackErrors;
        public List<Integer> channels = new ArrayList<>();
        public float elapsedS;
        public String diagnostic = "ok";
        public String detail = "";
    }

    /** One client station seen in monitor RX (airodump-ng style). */
    public static final class Client {
        public String mac = "";
        public String bssid = "";
        public String ssid = "";
        public int channel;
        public int rssi = -100;
        /** Seconds since the last frame from this MAC. */
        public float ageS;
    }

    /** Result of one audit action (known PINs, WPS probe, decloak, PBC). */
    public static final class Audit {
        public String tool = "";
        public boolean ok;
        public String error = "";
        public List<String> lines = new ArrayList<>();
    }

    /** Hidden-SSID decloak attempt. */
    public static final class Decloak {
        public boolean ok;
        public String ssid = "";
        public String detail = "";
        public int sent;
        public int planned;
        public String error = "";
    }

    /** WPS Push-Button capture. */
    public static final class Pbc {
        public boolean ok;
        public String psk = "";
        public String detail = "";
        public String status = "";
        public String error = "";
    }

    /**
     * Evil-twin comparison of the last scan: every BSSID that answers to the
     * same name, plus whether the group mixes vendors or security levels.
     */
    public static final class EvilTwin {
        public boolean ok = true;
        public String error = "";
        public boolean differentVendor;
        public boolean downgrade;
        public List<AccessPoint> aps = new ArrayList<>();
    }

    public static final class Capture {
        public String pke = "";
        public String pkr = "";
        public String nonce = "";
        public String hash1 = "";
        public String hash2 = "";
        public String authKey = "";
        public String enrolleeMac = "";
        public List<String> notes = new ArrayList<>();
    }

    public static final class Crack {
        public boolean ok;
        public String pin;
        public String firstHalf;
        public String mode;
        public String engine = "native";
        public float seconds;
        public List<String> notes = new ArrayList<>();
    }

    public static final class Verify {
        public boolean ok;
        public boolean attempted;
        public boolean pinOk;
        public String pin = "";
        public String psk;
        public String ssid;
        public String detail = "";
        public String statusCode = "";
        public Integer configError;
        public String configErrorName = "";
        public String flow = "same_session";
        public boolean reachedM1;
        public int identityReqs;
        public int eapolResends;
        public int ackFailures;
        public String stage = "assoc";
        public boolean hadEncryptedSettings;
        public Boolean decryptOk;
        public boolean m4Sent;
        public int assocCount;

        public boolean hasPsk() {
            return psk != null && !psk.trim().isEmpty();
        }
    }

    public static final class AutoOutcome {
        public boolean ok;
        public boolean pinRecovered;
        public Capture capture;
        public Crack crack;
        public Verify verify = new Verify();
        public String statusCode = "";
        public String flow = "none";
        public int assocCount;
        public String detail = "";
        public boolean engineError;
        public String error;
    }

    /** One captured WPA 4-way handshake, saved as a .pcap file. */
    public static final class Handshake {
        public boolean ok;
        /** True only when wifit3's crackability check found a real pair. */
        public boolean complete;
        /** Alias of {@link #complete}, explicit for the UI. */
        public boolean valid;
        public int validPairs;
        public String clientMac = "";
        public String pair = "";
        /** Where the app wrote it first (private cache). */
        public String path = "";
        /** Where the user finds it: Download/&lt;folder&gt;/&lt;name&gt;. */
        public String publicPath = "";
        /** Content URI when the capture was published through MediaStore or SAF. */
        public String publicUri = "";
        /** The same handshake as a hashcat -m 22000 (.hc22000) file. */
        public String hc22000Path = "";
        public String publicHc22000Path = "";
        public String publicHc22000Uri = "";
        public int frames;
        public int eapolFrames;
        public List<Integer> messages = new ArrayList<>();
        public int clients;
        public float elapsedS;
        public int deauthSent;
        public int deauthAcked;
        public int deauthBursts;
        public List<String> notes = new ArrayList<>();
        public String error = "";

        public boolean hasFile() {
            return (publicPath != null && !publicPath.trim().isEmpty())
                    || (path != null && !path.trim().isEmpty());
        }

        /** What the UI shows: the public path when publishing worked. */
        public String displayPath() {
            if (publicPath != null && !publicPath.trim().isEmpty()) {
                return publicPath;
            }
            return path == null ? "" : path;
        }

        /** The .hc22000 path when one was written, else "". */
        public String displayHashPath() {
            if (publicHc22000Path != null && !publicHc22000Path.trim().isEmpty()) {
                return publicHc22000Path;
            }
            return hc22000Path == null ? "" : hc22000Path;
        }

        public boolean hasHashFile() {
            return !displayHashPath().trim().isEmpty();
        }
    }

    /** One PMKID harvest: the hash the AP returned and where it was saved. */
    public static final class Pmkid {
        public boolean ok;
        public boolean harvested;
        public String pmkid = "";
        public String clientMac = "";
        /** Private staging path inside the app cache. */
        public String path = "";
        /** Where the user finds it: Download/&lt;folder&gt;/&lt;name&gt;. */
        public String publicPath = "";
        public String publicUri = "";
        public float elapsedS;
        public int attempts;
        public List<String> notes = new ArrayList<>();
        public String error = "";

        public boolean hasFile() {
            return (publicPath != null && !publicPath.trim().isEmpty())
                    || (path != null && !path.trim().isEmpty());
        }

        public String displayPath() {
            if (publicPath != null && !publicPath.trim().isEmpty()) {
                return publicPath;
            }
            return path == null ? "" : path;
        }
    }

    public static final class DriverStep {        public final String name;
        public final boolean ok;
        public final String detail;
        public DriverStep(String name, boolean ok, String detail) {
            this.name = name;
            this.ok = ok;
            this.detail = detail == null ? "" : detail;
        }
    }

    public static final class UsbAdapter {
        public String deviceName = "";
        public String productName = "";
        public String serial = "";
        public int vid;
        public int pid;
        public boolean hasPermission;
        public String chipset = "?";
        public String driverModule = "auto";
        public boolean supported;

        public String vidPid() {
            return String.format("%04x:%04x", vid, pid);
        }
    }
}
