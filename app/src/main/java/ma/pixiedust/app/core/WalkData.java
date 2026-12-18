package ma.pixiedust.app.core;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** Plain value objects for one GPS-tagged walk scan session. */
public final class WalkData {

    public static final String KIND_AP = "ap";
    public static final String KIND_CLIENT = "client";

    private WalkData() {
    }

    public static final class GpsPoint {
        public double lat;
        public double lon;
        public float accuracyM;
        public long timeMs;
    }

    public static final class Sample {
        public double lat;
        public double lon;
        public float accuracyM;
        public long timeMs;
        public int rssi = -100;
        public int channel;
    }

    public static final class Estimate {
        public boolean valid;
        public double lat;
        public double lon;
        public float radiusM;
        public int bestRssi = -100;
        public int sampleCount;
    }

    public static final class Track {
        public String kind = KIND_AP;
        public String id = "";
        public String name = "";
        public String bssid = "";
        public String ssid = "";
        public String vendor = "";
        public String model = "";
        public String encryption = "";
        public int channel;
        public int bestRssi = -100;
        public int passes;
        public List<Sample> samples = new ArrayList<>();

        public boolean isAp() {
            return KIND_AP.equals(kind);
        }

        public boolean isClient() {
            return KIND_CLIENT.equals(kind);
        }

        public String key() {
            return kind + ":" + (id == null ? "" : id.toLowerCase(Locale.US));
        }
    }

    public static final class Session {
        public String id = "";
        public String name = "";
        public long startedMs;
        public long endedMs;
        public int passCount;
        public List<GpsPoint> path = new ArrayList<>();
        public List<Track> tracks = new ArrayList<>();

        public Track findKey(String key) {
            if (key == null || key.isEmpty()) {
                return null;
            }
            for (Track track : tracks) {
                if (track.key().equalsIgnoreCase(key)) {
                    return track;
                }
            }
            return null;
        }

        public int apCount() {
            int count = 0;
            for (Track track : tracks) {
                if (track.isAp()) {
                    count++;
                }
            }
            return count;
        }

        public int clientCount() {
            int count = 0;
            for (Track track : tracks) {
                if (track.isClient()) {
                    count++;
                }
            }
            return count;
        }

        public int sampleCount() {
            int count = 0;
            for (Track track : tracks) {
                count += track.samples.size();
            }
            return count;
        }
    }

    public static Session copy(Session source) {
        if (source == null) {
            return null;
        }
        Session out = new Session();
        out.id = source.id;
        out.name = source.name;
        out.startedMs = source.startedMs;
        out.endedMs = source.endedMs;
        out.passCount = source.passCount;
        for (GpsPoint point : source.path) {
            GpsPoint copy = new GpsPoint();
            copy.lat = point.lat;
            copy.lon = point.lon;
            copy.accuracyM = point.accuracyM;
            copy.timeMs = point.timeMs;
            out.path.add(copy);
        }
        for (Track track : source.tracks) {
            Track copy = new Track();
            copy.kind = track.kind;
            copy.id = track.id;
            copy.name = track.name;
            copy.bssid = track.bssid;
            copy.ssid = track.ssid;
            copy.vendor = track.vendor;
            copy.model = track.model;
            copy.encryption = track.encryption;
            copy.channel = track.channel;
            copy.bestRssi = track.bestRssi;
            copy.passes = track.passes;
            for (Sample sample : track.samples) {
                Sample s = new Sample();
                s.lat = sample.lat;
                s.lon = sample.lon;
                s.accuracyM = sample.accuracyM;
                s.timeMs = sample.timeMs;
                s.rssi = sample.rssi;
                s.channel = sample.channel;
                copy.samples.add(s);
            }
            out.tracks.add(copy);
        }
        return out;
    }
}
