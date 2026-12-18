package ma.pixiedust.app.core;

import android.content.Context;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/** On-device JSON storage and CSV/GeoJSON export for walk scan sessions. */
public final class WalkStore {

    private final File dir;

    public WalkStore(Context context) {
        dir = new File(context.getApplicationContext().getFilesDir(), "walk_sessions");
    }

    public synchronized File save(WalkData.Session session) throws IOException, JSONException {
        if (!dir.isDirectory() && !dir.mkdirs()) {
            throw new IOException("Cannot create walk sessions folder");
        }
        if (session.id == null || session.id.trim().isEmpty()) {
            session.id = "walk_" + session.startedMs;
        }
        File target = new File(dir, safeName(session.id) + ".json");
        File temp = new File(dir, target.getName() + ".tmp");
        byte[] bytes = toJson(session).toString().getBytes(StandardCharsets.UTF_8);
        try (FileOutputStream out = new FileOutputStream(temp)) {
            out.write(bytes);
            out.getFD().sync();
        }
        if (target.exists() && !target.delete()) {
            //noinspection ResultOfMethodCallIgnored
            temp.delete();
            throw new IOException("Cannot replace " + target.getName());
        }
        if (!temp.renameTo(target)) {
            //noinspection ResultOfMethodCallIgnored
            temp.delete();
            throw new IOException("Cannot save " + target.getName());
        }
        return target;
    }

    public synchronized List<WalkData.Session> list() {
        List<WalkData.Session> out = new ArrayList<>();
        File[] files = dir.listFiles();
        if (files == null) {
            return out;
        }
        for (File file : files) {
            if (!file.isFile() || !file.getName().endsWith(".json")) {
                continue;
            }
            try {
                WalkData.Session session = fromJson(new JSONObject(readText(file)));
                out.add(session);
            } catch (Exception ignored) {
                // A damaged file must never hide the other saved walks.
            }
        }
        Collections.sort(out, (a, b) -> Long.compare(b.startedMs, a.startedMs));
        return out;
    }

    private static JSONObject toJson(WalkData.Session session) throws JSONException {
        JSONObject root = new JSONObject();
        root.put("version", 1);
        root.put("id", session.id);
        root.put("name", session.name);
        root.put("startedMs", session.startedMs);
        root.put("endedMs", session.endedMs);
        root.put("passCount", session.passCount);
        JSONArray path = new JSONArray();
        for (WalkData.GpsPoint point : session.path) {
            JSONObject p = new JSONObject();
            p.put("lat", point.lat);
            p.put("lon", point.lon);
            p.put("acc", round(point.accuracyM));
            p.put("t", point.timeMs);
            path.put(p);
        }
        root.put("path", path);
        JSONArray tracks = new JSONArray();
        for (WalkData.Track track : session.tracks) {
            JSONObject t = new JSONObject();
            t.put("kind", track.kind);
            t.put("id", track.id);
            t.put("name", track.name);
            t.put("bssid", track.bssid);
            t.put("ssid", track.ssid);
            t.put("vendor", track.vendor);
            t.put("model", track.model);
            t.put("encryption", track.encryption);
            t.put("channel", track.channel);
            t.put("bestRssi", track.bestRssi);
            t.put("passes", track.passes);
            JSONArray samples = new JSONArray();
            for (WalkData.Sample sample : track.samples) {
                JSONObject s = new JSONObject();
                s.put("lat", sample.lat);
                s.put("lon", sample.lon);
                s.put("acc", round(sample.accuracyM));
                s.put("t", sample.timeMs);
                s.put("rssi", sample.rssi);
                s.put("ch", sample.channel);
                samples.put(s);
            }
            t.put("samples", samples);
            tracks.put(t);
        }
        root.put("tracks", tracks);
        return root;
    }

    private static WalkData.Session fromJson(JSONObject root) {
        WalkData.Session session = new WalkData.Session();
        session.id = root.optString("id", "");
        session.name = root.optString("name", "");
        session.startedMs = root.optLong("startedMs", 0L);
        session.endedMs = root.optLong("endedMs", session.startedMs);
        session.passCount = root.optInt("passCount", 0);
        JSONArray path = root.optJSONArray("path");
        if (path != null) {
            for (int i = 0; i < path.length(); i++) {
                JSONObject p = path.optJSONObject(i);
                if (p == null) {
                    continue;
                }
                WalkData.GpsPoint point = new WalkData.GpsPoint();
                point.lat = p.optDouble("lat", Double.NaN);
                point.lon = p.optDouble("lon", Double.NaN);
                point.accuracyM = (float) p.optDouble("acc", 0.0);
                point.timeMs = p.optLong("t", 0L);
                if (LocationMath.finite(point.lat, point.lon)) {
                    session.path.add(point);
                }
            }
        }
        JSONArray tracks = root.optJSONArray("tracks");
        if (tracks != null) {
            for (int i = 0; i < tracks.length(); i++) {
                JSONObject t = tracks.optJSONObject(i);
                if (t == null) {
                    continue;
                }
                WalkData.Track track = new WalkData.Track();
                track.kind = t.optString("kind", WalkData.KIND_AP);
                track.id = t.optString("id", "");
                track.name = t.optString("name", "");
                track.bssid = t.optString("bssid", "");
                track.ssid = t.optString("ssid", "");
                track.vendor = t.optString("vendor", "");
                track.model = t.optString("model", "");
                track.encryption = t.optString("encryption", "");
                track.channel = t.optInt("channel", 0);
                track.bestRssi = t.optInt("bestRssi", -100);
                track.passes = t.optInt("passes", 0);
                JSONArray samples = t.optJSONArray("samples");
                if (samples != null) {
                    for (int j = 0; j < samples.length(); j++) {
                        JSONObject s = samples.optJSONObject(j);
                        if (s == null) {
                            continue;
                        }
                        WalkData.Sample sample = new WalkData.Sample();
                        sample.lat = s.optDouble("lat", Double.NaN);
                        sample.lon = s.optDouble("lon", Double.NaN);
                        sample.accuracyM = (float) s.optDouble("acc", 0.0);
                        sample.timeMs = s.optLong("t", 0L);
                        sample.rssi = s.optInt("rssi", -100);
                        sample.channel = s.optInt("ch", 0);
                        if (LocationMath.finite(sample.lat, sample.lon)) {
                            track.samples.add(sample);
                        }
                    }
                }
                session.tracks.add(track);
            }
        }
        return session;
    }

    public String csv(WalkData.Session session) {
        StringBuilder out = new StringBuilder();
        out.append("record,kind,id,name,bssid,ssid,channel,time_ms,lat,lon,accuracy_m,rssi,best_rssi,sample_count\n");
        for (WalkData.GpsPoint point : session.path) {
            out.append("path,path,,,,,,")
                    .append(point.timeMs).append(',')
                    .append(decimal(point.lat)).append(',')
                    .append(decimal(point.lon)).append(',')
                    .append(decimal(point.accuracyM))
                    .append(",,,\n");
        }
        for (WalkData.Track track : session.tracks) {
            WalkData.Estimate estimate = LocationMath.estimate(track.samples);
            if (estimate.valid) {
                out.append("estimate,")
                        .append(csv(track.kind)).append(',')
                        .append(csv(track.id)).append(',')
                        .append(csv(track.name)).append(',')
                        .append(csv(track.bssid)).append(',')
                        .append(csv(track.ssid)).append(',')
                        .append(track.channel).append(",,")
                        .append(decimal(estimate.lat)).append(',')
                        .append(decimal(estimate.lon)).append(',')
                        .append(decimal(estimate.radiusM)).append(",,")
                        .append(estimate.bestRssi).append(',')
                        .append(estimate.sampleCount).append('\n');
            }
            for (WalkData.Sample sample : track.samples) {
                out.append("sample,")
                        .append(csv(track.kind)).append(',')
                        .append(csv(track.id)).append(',')
                        .append(csv(track.name)).append(',')
                        .append(csv(track.bssid)).append(',')
                        .append(csv(track.ssid)).append(',')
                        .append(sample.channel).append(',')
                        .append(sample.timeMs).append(',')
                        .append(decimal(sample.lat)).append(',')
                        .append(decimal(sample.lon)).append(',')
                        .append(decimal(sample.accuracyM)).append(',')
                        .append(sample.rssi).append(',')
                        .append(track.bestRssi).append(',')
                        .append(track.samples.size()).append('\n');
            }
        }
        return out.toString();
    }

    public String geoJson(WalkData.Session session) throws JSONException {
        JSONObject root = new JSONObject();
        root.put("type", "FeatureCollection");
        JSONObject meta = new JSONObject();
        meta.put("session_id", session.id);
        meta.put("name", session.name);
        meta.put("started_ms", session.startedMs);
        meta.put("ended_ms", session.endedMs);
        root.put("properties", meta);
        JSONArray features = new JSONArray();

        if (!session.path.isEmpty()) {
            JSONArray coords = new JSONArray();
            for (WalkData.GpsPoint point : session.path) {
                coords.put(new JSONArray().put(point.lon).put(point.lat));
            }
            JSONObject geometry = new JSONObject();
            geometry.put("type", "LineString");
            geometry.put("coordinates", coords);
            JSONObject props = new JSONObject();
            props.put("record", "path");
            props.put("points", session.path.size());
            JSONObject feature = new JSONObject();
            feature.put("type", "Feature");
            feature.put("geometry", geometry);
            feature.put("properties", props);
            features.put(feature);
        }

        for (WalkData.Track track : session.tracks) {
            WalkData.Estimate estimate = LocationMath.estimate(track.samples);
            if (estimate.valid) {
                JSONObject geometry = new JSONObject();
                geometry.put("type", "Point");
                geometry.put("coordinates", new JSONArray().put(estimate.lon).put(estimate.lat));
                JSONObject props = trackProps(track);
                props.put("record", "estimate");
                props.put("best_rssi", estimate.bestRssi);
                props.put("samples", estimate.sampleCount);
                props.put("radius_m", round(estimate.radiusM));
                JSONObject feature = new JSONObject();
                feature.put("type", "Feature");
                feature.put("geometry", geometry);
                feature.put("properties", props);
                features.put(feature);
            }
            for (WalkData.Sample sample : track.samples) {
                JSONObject geometry = new JSONObject();
                geometry.put("type", "Point");
                geometry.put("coordinates", new JSONArray().put(sample.lon).put(sample.lat));
                JSONObject props = trackProps(track);
                props.put("record", "sample");
                props.put("rssi", sample.rssi);
                props.put("time_ms", sample.timeMs);
                props.put("sample_channel", sample.channel);
                props.put("accuracy_m", round(sample.accuracyM));
                JSONObject feature = new JSONObject();
                feature.put("type", "Feature");
                feature.put("geometry", geometry);
                feature.put("properties", props);
                features.put(feature);
            }
        }
        root.put("features", features);
        return root.toString();
    }

    private static String readText(File file) throws IOException {
        try (FileInputStream in = new FileInputStream(file)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[16 * 1024];
            int read;
            while ((read = in.read(buffer)) != -1) {
                out.write(buffer, 0, read);
            }
            return new String(out.toByteArray(), StandardCharsets.UTF_8);
        }
    }

    private static JSONObject trackProps(WalkData.Track track) throws JSONException {
        JSONObject props = new JSONObject();
        props.put("kind", track.kind);
        props.put("id", track.id);
        props.put("name", track.name);
        props.put("bssid", track.bssid);
        props.put("ssid", track.ssid);
        props.put("channel", track.channel);
        return props;
    }

    private static String csv(String value) {
        String v = value == null ? "" : value;
        if (v.indexOf(',') >= 0 || v.indexOf('"') >= 0 || v.indexOf('\n') >= 0 || v.indexOf('\r') >= 0) {
            return '"' + v.replace("\"", "\"\"") + '"';
        }
        return v;
    }

    private static String decimal(double value) {
        return String.format(Locale.US, "%.7f", value);
    }

    private static double round(float value) {
        return Math.round(value * 10.0) / 10.0;
    }

    private static String safeName(String value) {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < value.length() && out.length() < 60; i++) {
            char c = value.charAt(i);
            out.append(Character.isLetterOrDigit(c) || c == '-' || c == '_' ? c : '_');
        }
        return out.length() == 0 ? "walk" : out.toString();
    }
}
