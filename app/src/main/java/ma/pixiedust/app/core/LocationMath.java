package ma.pixiedust.app.core;

import java.util.List;

/** Signal-weighted position estimate and geodesic helpers for walk sessions. */
public final class LocationMath {

    private static final double EARTH_RADIUS_M = 6371000.0;
    private static final double METERS_PER_DEG_LAT = 110540.0;
    private static final double METERS_PER_DEG_LON = 111320.0;

    private LocationMath() {
    }

    public static WalkData.Estimate estimate(List<WalkData.Sample> samples) {
        WalkData.Estimate out = new WalkData.Estimate();
        if (samples == null || samples.isEmpty()) {
            return out;
        }
        int bestRssi = -127;
        WalkData.Sample ref = null;
        for (WalkData.Sample sample : samples) {
            if (!finite(sample.lat, sample.lon)) {
                continue;
            }
            if (ref == null) {
                ref = sample;
            }
            if (sample.rssi > bestRssi) {
                bestRssi = sample.rssi;
            }
        }
        if (ref == null) {
            return out;
        }

        double refLatRad = Math.toRadians(ref.lat);
        double cosLat = Math.max(0.01, Math.cos(refLatRad));
        double sumWeight = 0.0;
        double sumX = 0.0;
        double sumY = 0.0;
        double weightedAcc = 0.0;
        int strongCount = 0;
        boolean has5g = false;
        for (WalkData.Sample sample : samples) {
            if (sample.channel > 14) {
                has5g = true;
            }
        }
        // Only the strongest band (within 8 dB of the peak) locates the source:
        // samples far away only add noise and pull every AP to the walk center.
        int threshold = bestRssi - 8;
        for (WalkData.Sample sample : samples) {
            if (!finite(sample.lat, sample.lon) || sample.rssi < threshold) {
                continue;
            }
            double signalWeight = Math.pow(10.0, (sample.rssi - bestRssi) / 5.0);
            float acc = sample.accuracyM > 0f ? sample.accuracyM : 15f;
            double weight = signalWeight / Math.max(5.0, acc);
            double x = (sample.lon - ref.lon) * METERS_PER_DEG_LON * cosLat;
            double y = (sample.lat - ref.lat) * METERS_PER_DEG_LAT;
            sumWeight += weight;
            sumX += x * weight;
            sumY += y * weight;
            weightedAcc += acc * weight;
            strongCount++;
        }
        if (sumWeight <= 0.0 || strongCount == 0) {
            return out;
        }

        double estX = sumX / sumWeight;
        double estY = sumY / sumWeight;
        double variance = 0.0;
        for (WalkData.Sample sample : samples) {
            if (!finite(sample.lat, sample.lon) || sample.rssi < threshold) {
                continue;
            }
            double signalWeight = Math.pow(10.0, (sample.rssi - bestRssi) / 5.0);
            float acc = sample.accuracyM > 0f ? sample.accuracyM : 15f;
            double weight = signalWeight / Math.max(5.0, acc);
            double x = (sample.lon - ref.lon) * METERS_PER_DEG_LON * cosLat - estX;
            double y = (sample.lat - ref.lat) * METERS_PER_DEG_LAT - estY;
            variance += weight * (x * x + y * y);
        }
        double rms = Math.sqrt(variance / sumWeight);
        double avgAcc = weightedAcc / sumWeight;
        // Normal APs are ~30-50 m away indoors on 2.4 GHz, ~10-20 m on 5 GHz.
        double cap = has5g ? 45.0 : 80.0;
        float radius = (float) Math.max(5.0,
                Math.min(cap, rms + Math.min(25.0, avgAcc)));
        out.valid = true;
        out.lat = ref.lat + estY / METERS_PER_DEG_LAT;
        out.lon = ref.lon + estX / (METERS_PER_DEG_LON * cosLat);
        out.radiusM = radius;
        out.bestRssi = bestRssi;
        out.sampleCount = samples.size();
        return out;
    }

    public static double distanceMeters(double lat1, double lon1, double lat2, double lon2) {
        if (!finite(lat1, lon1) || !finite(lat2, lon2)) {
            return 0.0;
        }
        double dLat = Math.toRadians(lat2 - lat1);
        double dLon = Math.toRadians(lon2 - lon1);
        double a = Math.sin(dLat / 2.0) * Math.sin(dLat / 2.0)
                + Math.cos(Math.toRadians(lat1)) * Math.cos(Math.toRadians(lat2))
                * Math.sin(dLon / 2.0) * Math.sin(dLon / 2.0);
        return 2.0 * EARTH_RADIUS_M * Math.atan2(Math.sqrt(a), Math.sqrt(1.0 - a));
    }

    public static boolean finite(double lat, double lon) {
        return !Double.isNaN(lat) && !Double.isInfinite(lat)
                && !Double.isNaN(lon) && !Double.isInfinite(lon)
                && lat >= -90.0 && lat <= 90.0 && lon >= -180.0 && lon <= 180.0;
    }
}
