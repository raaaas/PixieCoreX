package ma.pixiedust.app.ui;

import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.RectF;
import android.graphics.Typeface;
import android.os.Handler;
import android.os.Looper;
import android.util.AttributeSet;
import android.util.LruCache;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewConfiguration;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import ma.pixiedust.app.core.WalkData;

/** Small native OpenStreetMap tile map with pan, pinch zoom, GPS path and signal overlays. */
public class OsmMapView extends View {

    public interface Listener {
        void onUserGesture();

        void onMarkerTap(String key);
    }

    public static final class Marker {
        public String key = "";
        public double lat;
        public double lon;
        public String label = "";
        public int color = 0xFF3B36C9;
        public boolean client;
        public boolean selected;
        public boolean showLabel;
        public float radiusM;
        public int radiusColor = 0xFF3B36C9;
    }

    public static final class HeatSample {
        public double lat;
        public double lon;
        public int rssi;

        public HeatSample(double lat, double lon, int rssi) {
            this.lat = lat;
            this.lon = lon;
            this.rssi = rssi;
        }
    }

    private static final double MAX_LAT = 85.05112878;
    private static final int TILE_SIZE = 256;
    private static final String TILE_URL = "https://tile.openstreetmap.org/%d/%d/%d.png";
    private static final double EARTH_CIRCUMFERENCE_M = 40075016.686;

    private final float density;
    private final int touchSlop;
    private final Paint tilePaint = new Paint(Paint.FILTER_BITMAP_FLAG);
    private final Paint backgroundPaint = new Paint();
    private final Paint pathHaloPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint pathPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint heatPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint markerPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint markerStrokePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint labelTextPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint labelBgPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint userPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint userHaloPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint circlePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint attributionPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint scalePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint scaleTextPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint scaleBgPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final RectF drawRect = new RectF();

    private final LruCache<String, Bitmap> memory = new LruCache<>(48);
    private final ExecutorService tileExecutor = Executors.newFixedThreadPool(3, r -> {
        Thread thread = new Thread(r, "osm-tiles");
        thread.setDaemon(true);
        return thread;
    });
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final Object tileLock = new Object();
    private final Set<String> inFlight = new HashSet<>();
    private final Map<String, Long> failedAt = new HashMap<>();
    private final File tileDir;

    private double centerLat = 20.0;
    private double centerLon = 0.0;
    private double zoom = 2.0;
    private boolean detached;

    private List<double[]> pathPoints = new ArrayList<>();
    private List<Marker> markers = new ArrayList<>();
    private List<HeatSample> heatSamples = new ArrayList<>();
    private boolean userValid;
    private double userLat;
    private double userLon;
    private float userAccuracyM;
    private Listener listener;

    private float downX;
    private float downY;
    private float lastX;
    private float lastY;
    private float lastPinchDistance;
    private float lastFocalX;
    private float lastFocalY;
    private boolean moved;

    public OsmMapView(Context context) {
        this(context, null);
    }

    public OsmMapView(Context context, AttributeSet attrs) {
        super(context, attrs);
        density = context.getResources().getDisplayMetrics().density;
        touchSlop = ViewConfiguration.get(context).getScaledTouchSlop();
        tileDir = new File(context.getApplicationContext().getCacheDir(), "osm_tiles");
        backgroundPaint.setColor(0xFFEDEBE3);
        pathHaloPaint.setStyle(Paint.Style.STROKE);
        pathHaloPaint.setStrokeCap(Paint.Cap.ROUND);
        pathHaloPaint.setStrokeJoin(Paint.Join.ROUND);
        pathHaloPaint.setStrokeWidth(dp(7f));
        pathHaloPaint.setColor(0xCCFFFFFF);
        pathPaint.setStyle(Paint.Style.STROKE);
        pathPaint.setStrokeCap(Paint.Cap.ROUND);
        pathPaint.setStrokeJoin(Paint.Join.ROUND);
        pathPaint.setStrokeWidth(dp(3.5f));
        pathPaint.setColor(0xFF3B36C9);
        markerStrokePaint.setStyle(Paint.Style.STROKE);
        markerStrokePaint.setStrokeWidth(dp(2f));
        markerStrokePaint.setColor(Color.WHITE);
        labelTextPaint.setTextSize(sp(10.5f));
        labelTextPaint.setColor(0xFF101828);
        labelTextPaint.setTypeface(Typeface.DEFAULT_BOLD);
        labelBgPaint.setColor(0xF2FFFFFF);
        labelBgPaint.setStyle(Paint.Style.FILL);
        userPaint.setColor(0xFF3B36C9);
        userHaloPaint.setColor(Color.WHITE);
        circlePaint.setStyle(Paint.Style.FILL);
        attributionPaint.setTextSize(sp(9.5f));
        attributionPaint.setColor(0xFF475467);
        scalePaint.setColor(0xFF101828);
        scalePaint.setStrokeWidth(dp(1.5f));
        scalePaint.setStyle(Paint.Style.STROKE);
        scaleTextPaint.setTextSize(sp(9.5f));
        scaleTextPaint.setColor(0xFF101828);
        scaleBgPaint.setColor(0xCCFFFFFF);
        scaleBgPaint.setStyle(Paint.Style.FILL);
    }

    public void setListener(Listener listener) {
        this.listener = listener;
    }

    public void setPath(List<WalkData.GpsPoint> points) {
        List<double[]> next = new ArrayList<>();
        if (points != null) {
            for (WalkData.GpsPoint point : points) {
                if (point != null && finite(point.lat) && finite(point.lon)) {
                    next.add(new double[]{point.lat, point.lon});
                }
            }
        }
        pathPoints = next;
        invalidate();
    }

    public void setMarkers(List<Marker> markers) {
        this.markers = markers == null ? new ArrayList<>() : new ArrayList<>(markers);
        invalidate();
    }

    public void setHeatSamples(List<HeatSample> samples) {
        this.heatSamples = samples == null ? new ArrayList<>() : new ArrayList<>(samples);
        invalidate();
    }

    public void setUserLocation(double lat, double lon, float accuracyM, boolean valid) {
        userValid = valid && finite(lat) && finite(lon);
        if (userValid) {
            userLat = lat;
            userLon = lon;
            userAccuracyM = accuracyM;
        }
        invalidate();
    }

    public void setCenter(double lat, double lon, double newZoom) {
        double z = clampZoom(newZoom);
        double latClamped = clampLat(lat);
        double lonNorm = normalizeLon(lon);
        zoom = z;
        centerLat = latClamped;
        centerLon = lonNorm;
        invalidate();
    }

    public void centerOn(double lat, double lon) {
        centerLat = clampLat(lat);
        centerLon = normalizeLon(lon);
        invalidate();
    }

    public void zoomBy(double delta) {
        double next = clampZoom(zoom + delta);
        zoomAround(getWidth() / 2f, getHeight() / 2f, next);
    }

    public void fitBounds(List<double[]> points) {
        if (points == null || points.isEmpty()) {
            return;
        }
        double minLat = 90.0;
        double maxLat = -90.0;
        double minLon = 180.0;
        double maxLon = -180.0;
        for (double[] point : points) {
            if (point == null || point.length < 2) {
                continue;
            }
            if (!finite(point[0]) || !finite(point[1])) {
                continue;
            }
            minLat = Math.min(minLat, point[0]);
            maxLat = Math.max(maxLat, point[0]);
            minLon = Math.min(minLon, point[1]);
            maxLon = Math.max(maxLon, point[1]);
        }
        if (minLat > maxLat) {
            return;
        }
        double centerLatValue = (minLat + maxLat) / 2.0;
        double centerLonValue = (minLon + maxLon) / 2.0;
        double northY = latToWorldY(maxLat, 0.0);
        double southY = latToWorldY(minLat, 0.0);
        double westX = lonToWorldX(minLon, 0.0);
        double eastX = lonToWorldX(maxLon, 0.0);
        double dx = Math.abs(eastX - westX);
        if (maxLon - minLon > 180.0) {
            dx = TILE_SIZE * 2.0 - dx;
        }
        double dy = Math.abs(southY - northY);
        int width = Math.max(getWidth(), 1);
        int height = Math.max(getHeight(), 1);
        float pad = dp(46f);
        double availW = Math.max(20.0, width - pad * 2.0);
        double availH = Math.max(20.0, height - pad * 2.0);
        double scale = Math.min(
                dx <= 0.00001 ? 1e6 : availW / dx,
                dy <= 0.00001 ? 1e6 : availH / dy);
        double fitZoom = scale >= 1e5 ? 17.0 : Math.log(scale) / Math.log(2.0);
        setCenter(centerLatValue, centerLonValue, Math.max(2.0, Math.min(18.0, fitZoom)));
    }

    @Override
    protected void onDetachedFromWindow() {
        detached = true;
        tileExecutor.shutdownNow();
        memory.evictAll();
        super.onDetachedFromWindow();
    }

    @Override
    protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        int width = getWidth();
        int height = getHeight();
        if (width <= 0 || height <= 0) {
            return;
        }
        canvas.drawRect(0, 0, width, height, backgroundPaint);
        drawTiles(canvas, width, height);
        drawPath(canvas);
        drawHeat(canvas, width, height);
        drawMarkers(canvas, width, height);
        drawUser(canvas, width, height);
        drawAttribution(canvas, width, height);
        drawScale(canvas, width, height);
    }

    private void drawTiles(Canvas canvas, int width, int height) {
        int tileZ = (int) Math.floor(zoom);
        if (tileZ < 0) {
            return;
        }
        if (tileZ > 19) {
            tileZ = 19;
        }
        double scale = Math.pow(2.0, zoom - tileZ);
        double tileScreen = TILE_SIZE * scale;
        double centerWx = lonToWorldX(centerLon, zoom);
        double centerWy = latToWorldY(centerLat, zoom);
        double left = centerWx - width / 2.0;
        double top = centerWy - height / 2.0;
        double right = left + width;
        double bottom = top + height;
        int tileCount = 1 << tileZ;
        int minTx = (int) Math.floor(left / tileScreen);
        int maxTx = (int) Math.floor((right - 0.001) / tileScreen);
        int minTy = (int) Math.floor(top / tileScreen);
        int maxTy = (int) Math.floor((bottom - 0.001) / tileScreen);
        for (int ty = minTy; ty <= maxTy; ty++) {
            if (ty < 0 || ty >= tileCount) {
                continue;
            }
            for (int tx = minTx; tx <= maxTx; tx++) {
                int wrapped = ((tx % tileCount) + tileCount) % tileCount;
                String key = tileZ + "/" + wrapped + "/" + ty;
                Bitmap bitmap = memory.get(key);
                if (bitmap == null) {
                    requestTile(key, tileZ, wrapped, ty);
                    continue;
                }
                float sx = (float) (tx * tileScreen - left);
                float sy = (float) (ty * tileScreen - top);
                drawRect.set(sx, sy, sx + (float) tileScreen, sy + (float) tileScreen);
                canvas.drawBitmap(bitmap, null, drawRect, tilePaint);
            }
        }
    }

    private void drawPath(Canvas canvas) {
        if (pathPoints.size() < 2) {
            return;
        }
        Path path = new Path();
        boolean started = false;
        for (double[] point : pathPoints) {
            float x = screenX(point[0], point[1]);
            float y = screenY(point[0], point[1]);
            if (!started) {
                path.moveTo(x, y);
                started = true;
            } else {
                path.lineTo(x, y);
            }
        }
        canvas.drawPath(path, pathHaloPaint);
        canvas.drawPath(path, pathPaint);
    }

    private void drawHeat(Canvas canvas, int width, int height) {
        if (heatSamples.isEmpty()) {
            return;
        }
        float radius = dp(4.2f);
        for (HeatSample sample : heatSamples) {
            if (sample == null || !finite(sample.lat) || !finite(sample.lon)) {
                continue;
            }
            float x = screenX(sample.lat, sample.lon);
            float y = screenY(sample.lat, sample.lon);
            if (x < -radius || y < -radius || x > width + radius || y > height + radius) {
                continue;
            }
            heatPaint.setColor(heatColor(sample.rssi));
            canvas.drawCircle(x, y, radius, heatPaint);
            heatPaint.setColor(0x99FFFFFF);
            heatPaint.setStyle(Paint.Style.STROKE);
            heatPaint.setStrokeWidth(dp(1f));
            canvas.drawCircle(x, y, radius, heatPaint);
            heatPaint.setStyle(Paint.Style.FILL);
        }
    }

    private void drawMarkers(Canvas canvas, int width, int height) {
        if (markers.isEmpty()) {
            return;
        }
        double mpp = metersPerPixel();
        for (Marker marker : markers) {
            if (marker == null || !finite(marker.lat) || !finite(marker.lon)) {
                continue;
            }
            float x = screenX(marker.lat, marker.lon);
            float y = screenY(marker.lat, marker.lon);
            if (marker.radiusM > 0f && mpp > 0.0) {
                float r = (float) (marker.radiusM / mpp);
                r = Math.max(dp(10f), Math.min(r, Math.max(width, height) * 1.5f));
                int base = marker.radiusColor;
                circlePaint.setColor(Color.argb(28, Color.red(base), Color.green(base), Color.blue(base)));
                canvas.drawCircle(x, y, r, circlePaint);
                circlePaint.setColor(Color.argb(130, Color.red(base), Color.green(base), Color.blue(base)));
                circlePaint.setStyle(Paint.Style.STROKE);
                circlePaint.setStrokeWidth(dp(1.5f));
                canvas.drawCircle(x, y, r, circlePaint);
                circlePaint.setStyle(Paint.Style.FILL);
            }
        }
        for (Marker marker : markers) {
            if (marker == null || !finite(marker.lat) || !finite(marker.lon)) {
                continue;
            }
            float x = screenX(marker.lat, marker.lon);
            float y = screenY(marker.lat, marker.lon);
            if (x < -dp(80f) || y < -dp(80f) || x > width + dp(80f) || y > height + dp(80f)) {
                continue;
            }
            float radius = marker.selected ? dp(11f) : dp(8f);
            if (marker.selected) {
                markerStrokePaint.setStyle(Paint.Style.STROKE);
                markerStrokePaint.setStrokeWidth(dp(2.5f));
                markerStrokePaint.setColor(marker.color);
                canvas.drawCircle(x, y, radius + dp(4f), markerStrokePaint);
            }
            if (marker.client) {
                Path diamond = new Path();
                float outer = radius + dp(2f);
                diamond.moveTo(x, y - outer);
                diamond.lineTo(x + outer, y);
                diamond.lineTo(x, y + outer);
                diamond.lineTo(x - outer, y);
                diamond.close();
                markerPaint.setColor(Color.WHITE);
                canvas.drawPath(diamond, markerPaint);
                diamond.reset();
                diamond.moveTo(x, y - radius);
                diamond.lineTo(x + radius, y);
                diamond.lineTo(x, y + radius);
                diamond.lineTo(x - radius, y);
                diamond.close();
                markerPaint.setColor(marker.color);
                canvas.drawPath(diamond, markerPaint);
            } else {
                markerPaint.setColor(Color.WHITE);
                canvas.drawCircle(x, y, radius + dp(2f), markerPaint);
                markerPaint.setColor(marker.color);
                canvas.drawCircle(x, y, radius, markerPaint);
            }
            if (marker.selected || marker.showLabel) {
                drawLabel(canvas, marker.label, x + radius + dp(5f), y, width, height);
            }
        }
    }

    private void drawLabel(Canvas canvas, String text, float anchorX, float anchorY,
                           int width, int height) {
        if (text == null || text.isEmpty()) {
            return;
        }
        String shown = text.length() > 22 ? text.substring(0, 21) + "\u2026" : text;
        float textWidth = labelTextPaint.measureText(shown);
        Paint.FontMetrics fm = labelTextPaint.getFontMetrics();
        float textHeight = fm.descent - fm.ascent;
        float padH = dp(5f);
        float padV = dp(3f);
        float boxW = textWidth + padH * 2f;
        float boxH = textHeight + padV * 2f;
        float left = anchorX;
        float top = anchorY - boxH / 2f;
        if (left + boxW > width - dp(4f)) {
            left = anchorX - (boxW + dp(20f));
        }
        if (left < dp(4f)) {
            left = dp(4f);
        }
        if (top < dp(4f)) {
            top = dp(4f);
        }
        if (top + boxH > height - dp(4f)) {
            top = height - dp(4f) - boxH;
        }
        drawRect.set(left, top, left + boxW, top + boxH);
        canvas.drawRoundRect(drawRect, dp(5f), dp(5f), labelBgPaint);
        canvas.drawText(shown, left + padH, top + padV - fm.ascent, labelTextPaint);
    }

    private void drawUser(Canvas canvas, int width, int height) {
        if (!userValid) {
            return;
        }
        float x = screenX(userLat, userLon);
        float y = screenY(userLat, userLon);
        if (userAccuracyM > 0f) {
            double mpp = metersPerPixel();
            if (mpp > 0.0) {
                float r = (float) (userAccuracyM / mpp);
                r = Math.max(dp(8f), Math.min(r, Math.max(width, height) * 1.2f));
                circlePaint.setColor(0x223B36C9);
                canvas.drawCircle(x, y, r, circlePaint);
                circlePaint.setColor(0x663B36C9);
                circlePaint.setStyle(Paint.Style.STROKE);
                circlePaint.setStrokeWidth(dp(1.2f));
                canvas.drawCircle(x, y, r, circlePaint);
                circlePaint.setStyle(Paint.Style.FILL);
            }
        }
        userHaloPaint.setColor(0xCCFFFFFF);
        canvas.drawCircle(x, y, dp(9f), userHaloPaint);
        userPaint.setColor(0xFF3B36C9);
        canvas.drawCircle(x, y, dp(6f), userPaint);
        userPaint.setColor(Color.WHITE);
        canvas.drawCircle(x, y, dp(2f), userPaint);
    }

    private void drawAttribution(Canvas canvas, int width, int height) {
        String text = "\u00a9 OpenStreetMap contributors";
        float textWidth = attributionPaint.measureText(text);
        float textHeight = attributionPaint.getTextSize();
        float left = dp(4f);
        float bottom = height - dp(4f);
        float top = bottom - textHeight - dp(4f);
        drawRect.set(left, top, left + textWidth + dp(8f), bottom);
        canvas.drawRoundRect(drawRect, dp(4f), dp(4f), scaleBgPaint);
        canvas.drawText(text, left + dp(4f), bottom - dp(3f), attributionPaint);
    }

    private void drawScale(Canvas canvas, int width, int height) {
        double mpp = metersPerPixel();
        if (mpp <= 0.0) {
            return;
        }
        double targetMeters = mpp * dp(78f);
        double[] steps = {1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000, 10000, 20000};
        double meters = steps[0];
        for (double step : steps) {
            if (step <= targetMeters) {
                meters = step;
            } else {
                break;
            }
        }
        float barPx = (float) (meters / mpp);
        String label = meters >= 1000
                ? String.format(Locale.US, "%.0f km", meters / 1000.0)
                : String.format(Locale.US, "%.0f m", meters);
        float textWidth = scaleTextPaint.measureText(label);
        float boxW = Math.max(barPx, textWidth) + dp(12f);
        float right = width - dp(6f);
        float bottom = height - dp(4f);
        float top = bottom - dp(26f);
        drawRect.set(right - boxW, top, right, bottom);
        canvas.drawRoundRect(drawRect, dp(4f), dp(4f), scaleBgPaint);
        float lineY = bottom - dp(8f);
        float x1 = right - dp(6f) - barPx;
        float x2 = right - dp(6f);
        canvas.drawLine(x1, lineY, x2, lineY, scalePaint);
        canvas.drawLine(x1, lineY - dp(3f), x1, lineY + dp(3f), scalePaint);
        canvas.drawLine(x2, lineY - dp(3f), x2, lineY + dp(3f), scalePaint);
        canvas.drawText(label, right - dp(6f) - textWidth, lineY - dp(5f), scaleTextPaint);
    }

    @Override
    public boolean onTouchEvent(MotionEvent event) {
        switch (event.getActionMasked()) {
            case MotionEvent.ACTION_DOWN:
                downX = event.getX();
                downY = event.getY();
                lastX = downX;
                lastY = downY;
                moved = false;
                lastPinchDistance = 0f;
                if (getParent() != null) {
                    getParent().requestDisallowInterceptTouchEvent(true);
                }
                return true;
            case MotionEvent.ACTION_POINTER_DOWN:
                if (event.getPointerCount() >= 2) {
                    lastPinchDistance = distance(event, 0, 1);
                    lastFocalX = (event.getX(0) + event.getX(1)) / 2f;
                    lastFocalY = (event.getY(0) + event.getY(1)) / 2f;
                    moved = true;
                }
                return true;
            case MotionEvent.ACTION_MOVE:
                if (event.getPointerCount() >= 2) {
                    float distance = distance(event, 0, 1);
                    float focalX = (event.getX(0) + event.getX(1)) / 2f;
                    float focalY = (event.getY(0) + event.getY(1)) / 2f;
                    if (lastPinchDistance > 0f) {
                        panByScreen(focalX - lastFocalX, focalY - lastFocalY);
                        double factor = distance / lastPinchDistance;
                        if (factor > 0.001) {
                            double newZoom = clampZoom(zoom + Math.log(factor) / Math.log(2.0));
                            zoomAround(focalX, focalY, newZoom);
                        }
                        notifyGesture();
                    }
                    lastPinchDistance = distance;
                    lastFocalX = focalX;
                    lastFocalY = focalY;
                    moved = true;
                } else if (event.getPointerCount() == 1) {
                    float x = event.getX(0);
                    float y = event.getY(0);
                    float dx = x - lastX;
                    float dy = y - lastY;
                    if (Math.abs(dx) > 0.5f || Math.abs(dy) > 0.5f) {
                        panByScreen(dx, dy);
                        if (Math.hypot(x - downX, y - downY) > touchSlop) {
                            moved = true;
                            notifyGesture();
                        }
                    }
                    lastX = x;
                    lastY = y;
                }
                return true;
            case MotionEvent.ACTION_POINTER_UP:
                lastPinchDistance = 0f;
                if (event.getPointerCount() >= 2) {
                    int keep = event.getActionIndex() == 0 ? 1 : 0;
                    if (keep < event.getPointerCount()) {
                        lastX = event.getX(keep);
                        lastY = event.getY(keep);
                    }
                }
                return true;
            case MotionEvent.ACTION_UP:
                if (getParent() != null) {
                    getParent().requestDisallowInterceptTouchEvent(false);
                }
                if (!moved) {
                    performClick();
                    Marker marker = hitMarker(downX, downY);
                    if (marker != null && listener != null) {
                        listener.onMarkerTap(marker.key);
                    }
                }
                return true;
            case MotionEvent.ACTION_CANCEL:
                if (getParent() != null) {
                    getParent().requestDisallowInterceptTouchEvent(false);
                }
                lastPinchDistance = 0f;
                return true;
            default:
                return super.onTouchEvent(event);
        }
    }

    @Override
    public boolean performClick() {
        return super.performClick();
    }

    private Marker hitMarker(float x, float y) {
        Marker best = null;
        float bestDistance = dp(28f);
        for (Marker marker : markers) {
            if (marker == null || !finite(marker.lat) || !finite(marker.lon)) {
                continue;
            }
            float mx = screenX(marker.lat, marker.lon);
            float my = screenY(marker.lat, marker.lon);
            float d = (float) Math.hypot(mx - x, my - y);
            if (d < bestDistance) {
                bestDistance = d;
                best = marker;
            }
        }
        return best;
    }

    private void notifyGesture() {
        if (listener != null) {
            listener.onUserGesture();
        }
    }

    private void panByScreen(float dx, float dy) {
        double centerWx = lonToWorldX(centerLon, zoom) - dx;
        double centerWy = latToWorldY(centerLat, zoom) - dy;
        centerLat = clampLat(worldYToLat(centerWy, zoom));
        centerLon = normalizeLon(worldXToLon(centerWx, zoom));
        invalidate();
    }

    private void zoomAround(float screenX, float screenY, double newZoom) {
        double[] geo = screenToLatLon(screenX, screenY);
        zoom = newZoom;
        double geoWx = lonToWorldX(geo[1], zoom);
        double geoWy = latToWorldY(geo[0], zoom);
        double centerWx = geoWx + getWidth() / 2.0 - screenX;
        double centerWy = geoWy + getHeight() / 2.0 - screenY;
        centerLat = clampLat(worldYToLat(centerWy, zoom));
        centerLon = normalizeLon(worldXToLon(centerWx, zoom));
        invalidate();
    }

    private double[] screenToLatLon(float x, float y) {
        double centerWx = lonToWorldX(centerLon, zoom);
        double centerWy = latToWorldY(centerLat, zoom);
        double wx = centerWx + x - getWidth() / 2.0;
        double wy = centerWy + y - getHeight() / 2.0;
        return new double[]{worldYToLat(wy, zoom), worldXToLon(wx, zoom)};
    }

    private float screenX(double lat, double lon) {
        double world = worldSize(zoom);
        double dx = lonToWorldX(lon, zoom) - lonToWorldX(centerLon, zoom);
        while (dx > world / 2.0) {
            dx -= world;
        }
        while (dx < -world / 2.0) {
            dx += world;
        }
        return (float) (getWidth() / 2.0 + dx);
    }

    private float screenY(double lat, double lon) {
        return (float) (getHeight() / 2.0 + latToWorldY(lat, zoom) - latToWorldY(centerLat, zoom));
    }

    private double metersPerPixel() {
        return EARTH_CIRCUMFERENCE_M * Math.cos(Math.toRadians(centerLat))
                / (TILE_SIZE * Math.pow(2.0, zoom));
    }

    private static double worldSize(double atZoom) {
        return TILE_SIZE * Math.pow(2.0, atZoom);
    }

    private static double lonToWorldX(double lon, double atZoom) {
        return (lon + 180.0) / 360.0 * worldSize(atZoom);
    }

    private static double latToWorldY(double lat, double atZoom) {
        double clamped = clampLat(lat);
        double sin = Math.sin(Math.toRadians(clamped));
        double y = 0.5 - Math.log((1.0 + sin) / (1.0 - sin)) / (4.0 * Math.PI);
        return y * worldSize(atZoom);
    }

    private static double worldXToLon(double x, double atZoom) {
        return x / worldSize(atZoom) * 360.0 - 180.0;
    }

    private static double worldYToLat(double y, double atZoom) {
        double n = Math.PI - 2.0 * Math.PI * y / worldSize(atZoom);
        return Math.toDegrees(Math.atan(Math.sinh(n)));
    }

    private static double clampLat(double lat) {
        return Math.max(-MAX_LAT, Math.min(MAX_LAT, lat));
    }

    private static double clampZoom(double value) {
        return Math.max(2.0, Math.min(21.0, value));
    }

    private static double normalizeLon(double lon) {
        double value = lon;
        while (value < -180.0) {
            value += 360.0;
        }
        while (value >= 180.0) {
            value -= 360.0;
        }
        return value;
    }

    private static int heatColor(int rssi) {
        if (rssi >= -55) {
            return 0xE6D92D20;
        }
        if (rssi >= -68) {
            return 0xE6F79009;
        }
        if (rssi >= -80) {
            return 0xCC3B36C9;
        }
        return 0x998A93A3;
    }

    private void requestTile(String key, int z, int x, int y) {
        if (detached) {
            return;
        }
        synchronized (tileLock) {
            if (inFlight.contains(key)) {
                return;
            }
            Long failed = failedAt.get(key);
            if (failed != null && System.currentTimeMillis() - failed < 30000L) {
                return;
            }
            inFlight.add(key);
        }
        tileExecutor.execute(() -> {
            Bitmap bitmap = null;
            File file = tileFile(z, x, y);
            try {
                if (!file.isFile() || file.length() == 0L) {
                    downloadTile(z, x, y, file);
                }
                bitmap = BitmapFactory.decodeFile(file.getAbsolutePath());
                if (bitmap == null && file.exists()) {
                    //noinspection ResultOfMethodCallIgnored
                    file.delete();
                }
            } catch (Throwable ignored) {
                bitmap = null;
            }
            final Bitmap loaded = bitmap;
            synchronized (tileLock) {
                inFlight.remove(key);
                if (loaded == null) {
                    failedAt.put(key, System.currentTimeMillis());
                } else {
                    failedAt.remove(key);
                }
            }
            if (loaded != null && !detached) {
                mainHandler.post(() -> {
                    if (!detached) {
                        memory.put(key, loaded);
                        invalidate();
                    }
                });
            }
        });
    }

    private File tileFile(int z, int x, int y) {
        return new File(tileDir, z + "/" + x + "/" + y + ".png");
    }

    private void downloadTile(int z, int x, int y, File file) throws java.io.IOException {
        File parent = file.getParentFile();
        if (parent != null && !parent.isDirectory() && !parent.mkdirs()) {
            return;
        }
        File temp = new File(file.getAbsolutePath() + ".tmp");
        HttpURLConnection connection = null;
        try {
            URL url = new URL(String.format(Locale.US, TILE_URL, z, x, y));
            connection = (HttpURLConnection) url.openConnection();
            connection.setConnectTimeout(8000);
            connection.setReadTimeout(10000);
            connection.setInstanceFollowRedirects(true);
            connection.setRequestProperty("User-Agent",
                    "PixieCoreX/1.1.1 (Android; ma.pixiedust.app)");
            connection.setRequestProperty("Accept", "image/png,image/*;q=0.8");
            int code = connection.getResponseCode();
            if (code != HttpURLConnection.HTTP_OK) {
                //noinspection ResultOfMethodCallIgnored
                temp.delete();
                return;
            }
            try (InputStream in = connection.getInputStream();
                 FileOutputStream out = new FileOutputStream(temp)) {
                byte[] buffer = new byte[8192];
                int read;
                while ((read = in.read(buffer)) != -1) {
                    out.write(buffer, 0, read);
                }
            }
            if (temp.length() == 0L) {
                //noinspection ResultOfMethodCallIgnored
                temp.delete();
                return;
            }
            if (file.exists()) {
                //noinspection ResultOfMethodCallIgnored
                file.delete();
            }
            if (!temp.renameTo(file)) {
                //noinspection ResultOfMethodCallIgnored
                temp.delete();
            }
        } finally {
            if (connection != null) {
                connection.disconnect();
            }
        }
    }

    private float distance(MotionEvent event, int first, int second) {
        float dx = event.getX(first) - event.getX(second);
        float dy = event.getY(first) - event.getY(second);
        return (float) Math.hypot(dx, dy);
    }

    private static boolean finite(double value) {
        return !Double.isNaN(value) && !Double.isInfinite(value);
    }

    private float dp(float value) {
        return value * density;
    }

    private float sp(float value) {
        return value * getResources().getDisplayMetrics().scaledDensity;
    }
}
