package ma.pixiedust.app.ui;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Typeface;
import android.util.AttributeSet;
import android.view.MotionEvent;
import android.view.View;

import java.util.ArrayList;
import java.util.List;

/** Radial/tree network diagram: selected AP above, monitor clients and LAN hosts below. */
public class NetworkMapView extends View {

    public static final int KIND_AP = 0;
    public static final int KIND_WIFI = 1;
    public static final int KIND_LAN = 2;
    public static final int KIND_BOTH = 3;

    public static final class Node {
        public String key = "";
        public String title = "";
        public String subtitle = "";
        public int kind = KIND_WIFI;
        public boolean selected;
    }

    public interface OnNodeTap {
        void onNodeTap(String key);
    }

    private final float density;
    private final float scaledDensity;
    private final Paint backgroundPaint = new Paint();
    private final Paint linePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint titlePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint subtitlePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint nodePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint ringPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint legendPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint legendTextPaint = new Paint(Paint.ANTI_ALIAS_FLAG);

    private List<Node> nodes = new ArrayList<>();
    private final List<float[]> nodePositions = new ArrayList<>();
    private OnNodeTap listener;
    private float apX;
    private float apY;

    public NetworkMapView(Context context) {
        this(context, null);
    }

    public NetworkMapView(Context context, AttributeSet attrs) {
        super(context, attrs);
        density = context.getResources().getDisplayMetrics().density;
        scaledDensity = context.getResources().getDisplayMetrics().scaledDensity;
        backgroundPaint.setColor(Color.WHITE);
        linePaint.setColor(0xFFE1DED3);
        linePaint.setStrokeWidth(dp(1.4f));
        linePaint.setStyle(Paint.Style.STROKE);
        titlePaint.setTextAlign(Paint.Align.CENTER);
        titlePaint.setTextSize(scaledDensity * 11.5f);
        titlePaint.setColor(0xFF101828);
        titlePaint.setTypeface(Typeface.DEFAULT_BOLD);
        subtitlePaint.setTextAlign(Paint.Align.CENTER);
        subtitlePaint.setTextSize(scaledDensity * 9.5f);
        subtitlePaint.setColor(0xFF667085);
        nodePaint.setStyle(Paint.Style.FILL);
        ringPaint.setStyle(Paint.Style.STROKE);
        ringPaint.setColor(Color.WHITE);
        ringPaint.setStrokeWidth(dp(2.5f));
        legendPaint.setStyle(Paint.Style.FILL);
        legendTextPaint.setTextSize(scaledDensity * 10f);
        legendTextPaint.setColor(0xFF475467);
    }

    public void setOnNodeTap(OnNodeTap listener) {
        this.listener = listener;
    }

    public void setNodes(List<Node> newNodes) {
        nodes = newNodes == null ? new ArrayList<>() : new ArrayList<>(newNodes);
        requestLayout();
        invalidate();
    }

    @Override
    protected void onMeasure(int widthMeasureSpec, int heightMeasureSpec) {
        int width = MeasureSpec.getSize(widthMeasureSpec);
        if (MeasureSpec.getMode(widthMeasureSpec) == MeasureSpec.UNSPECIFIED) {
            width = (int) dp(360f);
        }
        int columns = Math.max(2, (int) (width / dp(96f)));
        int devices = countDevices();
        int rows = Math.max(1, (int) Math.ceil(devices / (double) columns));
        int height = (int) Math.max(dp(250f),
                dp(120f) + rows * dp(106f) + dp(42f));
        setMeasuredDimension(resolveSize(width, widthMeasureSpec), height);
    }

    private int countDevices() {
        int count = 0;
        for (Node node : nodes) {
            if (node.kind != KIND_AP) {
                count++;
            }
        }
        return count;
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
        nodePositions.clear();

        Node ap = null;
        for (Node node : nodes) {
            if (node.kind == KIND_AP) {
                ap = node;
                break;
            }
        }
        apX = width / 2f;
        apY = dp(48f);
        if (ap != null) {
            drawAp(canvas, ap, apX, apY, width);
        } else {
            drawEmptyAp(canvas, apX, apY);
        }

        List<Node> devices = new ArrayList<>();
        for (Node node : nodes) {
            if (node.kind != KIND_AP) {
                devices.add(node);
            }
        }
        if (devices.isEmpty()) {
            titlePaint.setColor(0xFF8A93A3);
            titlePaint.setTextSize(scaledDensity * 12f);
            canvas.drawText("No devices found yet", width / 2f, dp(155f), titlePaint);
            titlePaint.setTextSize(scaledDensity * 11.5f);
            titlePaint.setColor(0xFF101828);
            drawLegend(canvas, width, height);
            return;
        }
        int columns = Math.max(2, (int) (width / dp(96f)));
        float cellWidth = width / (float) columns;
        int startY = (int) dp(126f);
        int rowHeight = (int) dp(106f);
        for (int i = 0; i < devices.size(); i++) {
            Node node = devices.get(i);
            int col = i % columns;
            int row = i / columns;
            float cx = col * cellWidth + cellWidth / 2f;
            float cy = startY + row * rowHeight + dp(20f);
            float lineStartY = apY + dp(26f);
            float targetY = cy - dp(20f);
            canvas.drawLine(apX, lineStartY, cx, targetY, linePaint);
            drawDevice(canvas, node, cx, cy, cellWidth);
            nodePositions.add(new float[]{cx, cy, dp(28f)});
        }
        drawLegend(canvas, width, height);
    }

    private void drawAp(Canvas canvas, Node node, float cx, float cy, int width) {
        nodePaint.setColor(0xFF3B36C9);
        canvas.drawCircle(cx, cy, dp(24f), nodePaint);
        ringPaint.setColor(Color.WHITE);
        canvas.drawCircle(cx, cy, dp(24f), ringPaint);
        if (node.selected) {
            ringPaint.setColor(0xFF3B36C9);
            ringPaint.setStrokeWidth(dp(2f));
            canvas.drawCircle(cx, cy, dp(29f), ringPaint);
            ringPaint.setStrokeWidth(dp(2.5f));
        }
        titlePaint.setColor(Color.WHITE);
        titlePaint.setTextSize(scaledDensity * 10f);
        canvas.drawText("AP", cx, cy + dp(3.5f), titlePaint);
        titlePaint.setColor(0xFF101828);
        titlePaint.setTextSize(scaledDensity * 12.5f);
        String label = truncate(node.title == null ? "" : node.title, width - dp(32f), titlePaint);
        canvas.drawText(label, cx, cy + dp(42f), titlePaint);
        String sub = truncate(node.subtitle == null ? "" : node.subtitle, width - dp(48f), subtitlePaint);
        canvas.drawText(sub, cx, cy + dp(56f), subtitlePaint);
    }

    private void drawEmptyAp(Canvas canvas, float cx, float cy) {
        nodePaint.setColor(0xFFE9E6DC);
        canvas.drawCircle(cx, cy, dp(24f), nodePaint);
        titlePaint.setColor(0xFF475467);
        titlePaint.setTextSize(scaledDensity * 11f);
        canvas.drawText("Select an AP", cx, cy + dp(4f), titlePaint);
    }

    private void drawDevice(Canvas canvas, Node node, float cx, float cy, float cellWidth) {
        int color;
        switch (node.kind) {
            case KIND_LAN:
                color = 0xFF3B36C9;
                break;
            case KIND_BOTH:
                color = 0xFF0E7A55;
                break;
            case KIND_WIFI:
            default:
                color = 0xFFD98A00;
                break;
        }
        if (node.selected) {
            ringPaint.setColor(color);
            ringPaint.setStrokeWidth(dp(2f));
            canvas.drawCircle(cx, cy, dp(23f), ringPaint);
            ringPaint.setStrokeWidth(dp(2.5f));
        }
        nodePaint.setColor(color);
        canvas.drawCircle(cx, cy, dp(18f), nodePaint);
        // Small inner symbol: W for Wi-Fi, IP/LAN dot otherwise.
        nodePaint.setColor(Color.WHITE);
        canvas.drawCircle(cx, cy, dp(4f), nodePaint);
        titlePaint.setColor(0xFF101828);
        titlePaint.setTextSize(scaledDensity * 10.5f);
        String title = truncate(node.title == null ? "" : node.title,
                cellWidth - dp(8f), titlePaint);
        canvas.drawText(title, cx, cy + dp(32f), titlePaint);
        if (node.subtitle != null && !node.subtitle.isEmpty()) {
            String sub = truncate(node.subtitle, cellWidth - dp(8f), subtitlePaint);
            canvas.drawText(sub, cx, cy + dp(45f), subtitlePaint);
        }
    }

    private void drawLegend(Canvas canvas, int width, int height) {
        float y = height - dp(16f);
        float x = dp(14f);
        legendPaint.setColor(0xFF3B36C9);
        canvas.drawCircle(x, y - dp(3f), dp(4f), legendPaint);
        float textX = x + dp(9f);
        canvas.drawText("LAN device", textX, y, legendTextPaint);
        x = textX + legendTextPaint.measureText("LAN device") + dp(16f);
        legendPaint.setColor(0xFFD98A00);
        canvas.drawCircle(x, y - dp(3f), dp(4f), legendPaint);
        textX = x + dp(9f);
        canvas.drawText("Wi-Fi client", textX, y, legendTextPaint);
        x = textX + legendTextPaint.measureText("Wi-Fi client") + dp(16f);
        legendPaint.setColor(0xFF0E7A55);
        canvas.drawCircle(x, y - dp(3f), dp(4f), legendPaint);
        canvas.drawText("Both", x + dp(9f), y, legendTextPaint);
    }

    private static String truncate(String text, float maxWidth, Paint paint) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        if (paint.measureText(text) <= maxWidth) {
            return text;
        }
        String value = text;
        while (value.length() > 1 && paint.measureText(value + "\u2026") > maxWidth) {
            value = value.substring(0, value.length() - 1);
        }
        return value + "\u2026";
    }

    @Override
    public boolean onTouchEvent(MotionEvent event) {
        if (event.getActionMasked() == MotionEvent.ACTION_UP) {
            performClick();
            List<Node> devices = new ArrayList<>();
            for (Node node : nodes) {
                if (node.kind != KIND_AP) {
                    devices.add(node);
                }
            }
            int best = -1;
            float bestDist = dp(30f);
            for (int i = 0; i < nodePositions.size() && i < devices.size(); i++) {
                float[] pos = nodePositions.get(i);
                float dist = (float) Math.hypot(event.getX() - pos[0], event.getY() - pos[1]);
                if (dist < bestDist) {
                    bestDist = dist;
                    best = i;
                }
            }
            if (best >= 0 && listener != null) {
                listener.onNodeTap(devices.get(best).key);
            }
            return true;
        }
        return true;
    }

    @Override
    public boolean performClick() {
        return super.performClick();
    }

    private float dp(float value) {
        return value * density;
    }
}
