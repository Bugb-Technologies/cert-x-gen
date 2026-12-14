package io.bugb.cxgprobe;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.ComponentName;
import android.content.ContentResolver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ProviderInfo;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.os.Process;
import android.util.Base64;
import java.nio.charset.StandardCharsets;
import java.util.Iterator;
import java.util.concurrent.TimeUnit;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * cxg's attacker vantage on an Android device. cxg runs it with
 * {@code am instrument -w -e req <base64url JSON> io.bugb.cxgprobe/.Probe}; it runs in this
 * app's own process and uid, makes one call to a component of the app under test, and
 * answers with {@code INSTRUMENTATION_RESULT: reply=<base64 JSON>}.
 *
 * <p>Requests: {@code {"scope": pkg, "op": "query", "uri", "projection", "selection",
 * "selectionArgs", "sortOrder"}} reads an exported content provider; {@code {"scope": pkg,
 * "op": "activity"|"service", "component": "pkg/cls", "action", "data", "extras",
 * "timeoutMs"}} starts an activity for its result or starts a service. A component outside
 * {@code scope} is refused before it is called.
 */
// @comment -- "The probe holds no permission and no credential: what it reaches, any app installed on the device reaches. It reports its own uid so cxg can refuse an answer that did not come from this app's process."
// @comment -- "Scope is enforced here as well as in cxg: a provider authority is resolved to its package before it is queried, and a component outside the app under test is never called."
public class Probe extends Instrumentation {
    static final int MAX_ROWS = 200;
    static final int MAX_CHARS = 4096;

    private Bundle arguments;

    @Override
    public void onCreate(Bundle arguments) {
        this.arguments = arguments;
        start();
    }

    @Override
    public void onStart() {
        JSONObject reply;
        try {
            String raw = arguments == null ? null : arguments.getString("req");
            if (raw == null) throw new IllegalArgumentException("no req argument");
            byte[] bytes = Base64.decode(raw, Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
            reply = handle(new JSONObject(new String(bytes, StandardCharsets.UTF_8)));
        } catch (Throwable t) {
            reply = failure(false, t);
        }
        try {
            reply.put("probe", new JSONObject()
                .put("package", getContext().getPackageName())
                .put("uid", Process.myUid()));
        } catch (JSONException e) {
            // A put with a string key and a plain value does not throw.
        }
        Bundle out = new Bundle();
        out.putString("reply", Base64.encodeToString(
            reply.toString().getBytes(StandardCharsets.UTF_8), Base64.NO_WRAP));
        finish(Activity.RESULT_OK, out);
    }

    private JSONObject handle(JSONObject req) throws JSONException {
        String scope = req.getString("scope");
        String op = req.getString("op");
        switch (op) {
            case "query":
                return query(scope, req);
            case "activity":
            case "service":
                return start(scope, op, req);
            default:
                throw new IllegalArgumentException("unknown op " + op);
        }
    }

    private JSONObject query(String scope, JSONObject req) throws JSONException {
        Uri uri = Uri.parse(req.getString("uri"));
        if (!ContentResolver.SCHEME_CONTENT.equals(uri.getScheme()) || uri.getAuthority() == null) {
            throw new IllegalArgumentException("uri must be content://<authority>/...");
        }
        Context context = getContext();
        ProviderInfo info = context.getPackageManager().resolveContentProvider(uri.getAuthority(), 0);
        if (info == null) {
            return new JSONObject().put("ok", false).put("reached", false)
                .put("error", "no provider on the device answers " + uri.getAuthority());
        }
        if (!scope.equals(info.packageName)) {
            return new JSONObject().put("ok", false).put("reached", false)
                .put("package", info.packageName)
                .put("error", "the provider belongs to " + info.packageName + ", not " + scope);
        }
        JSONObject reply = new JSONObject().put("package", info.packageName);
        Cursor rows;
        try {
            rows = context.getContentResolver().query(uri, strings(req.optJSONArray("projection")),
                optString(req, "selection"), strings(req.optJSONArray("selectionArgs")),
                optString(req, "sortOrder"));
        } catch (SecurityException e) {
            return reply.put("ok", false).put("reached", true).put("denied", true)
                .put("error", String.valueOf(e.getMessage()));
        } catch (RuntimeException e) {
            return reply.put("ok", false).put("reached", true).put("error", describe(e));
        }
        if (rows == null) {
            return reply.put("ok", false).put("reached", false)
                .put("error", "the provider returned no cursor");
        }
        try {
            JSONArray columns = new JSONArray();
            for (String c : rows.getColumnNames()) columns.put(c);
            JSONArray out = new JSONArray();
            boolean truncated = false;
            while (rows.moveToNext()) {
                if (out.length() >= MAX_ROWS) {
                    truncated = true;
                    break;
                }
                JSONObject row = new JSONObject();
                for (int i = 0; i < rows.getColumnCount(); i++) {
                    row.put(rows.getColumnName(i), cell(rows, i));
                }
                out.put(row);
            }
            return reply.put("ok", true).put("reached", true).put("columns", columns)
                .put("rows", out).put("truncated", truncated);
        } finally {
            rows.close();
        }
    }

    private static Object cell(Cursor rows, int i) {
        switch (rows.getType(i)) {
            case Cursor.FIELD_TYPE_NULL:
                return JSONObject.NULL;
            case Cursor.FIELD_TYPE_BLOB:
                return "base64:" + Base64.encodeToString(rows.getBlob(i), Base64.NO_WRAP);
            default:
                return cap(rows.getString(i));
        }
    }

    private JSONObject start(String scope, String op, JSONObject req) throws JSONException {
        ComponentName component = ComponentName.unflattenFromString(req.getString("component"));
        if (component == null) throw new IllegalArgumentException("component must be pkg/class");
        JSONObject reply = new JSONObject().put("package", component.getPackageName());
        if (!scope.equals(component.getPackageName())) {
            return reply.put("ok", false).put("reached", false)
                .put("error", "the component belongs to " + component.getPackageName() + ", not " + scope);
        }
        Intent intent = new Intent().setComponent(component);
        String action = optString(req, "action");
        if (action != null) intent.setAction(action);
        String data = optString(req, "data");
        if (data != null) intent.setData(Uri.parse(data));
        JSONObject extras = req.optJSONObject("extras");
        if (extras != null) {
            for (Iterator<String> keys = extras.keys(); keys.hasNext(); ) {
                String k = keys.next();
                Object v = extras.get(k);
                if (v instanceof Boolean) intent.putExtra(k, (Boolean) v);
                else if (v instanceof Integer) intent.putExtra(k, (Integer) v);
                else if (v instanceof Long) intent.putExtra(k, (Long) v);
                else if (v instanceof Number) intent.putExtra(k, ((Number) v).doubleValue());
                else if (v == JSONObject.NULL) intent.putExtra(k, (String) null);
                else intent.putExtra(k, String.valueOf(v));
            }
        }
        if ("service".equals(op)) return service(reply, intent);
        return activity(reply, intent, req.optLong("timeoutMs", 5000));
    }

    private JSONObject service(JSONObject reply, Intent intent) throws JSONException {
        try {
            ComponentName started = getContext().startService(intent);
            if (started == null) {
                return reply.put("ok", false).put("reached", false)
                    .put("error", "no such service");
            }
            return reply.put("ok", true).put("reached", true).put("started", true);
        } catch (SecurityException e) {
            return reply.put("ok", false).put("reached", true).put("denied", true)
                .put("error", String.valueOf(e.getMessage()));
        } catch (RuntimeException e) {
            return reply.put("ok", false).put("reached", true).put("error", describe(e));
        }
    }

    /** Starts the activity for its result from this app's own Trampoline activity. */
    private JSONObject activity(JSONObject reply, Intent target, long timeoutMs) throws JSONException {
        Trampoline.reset();
        Intent own = new Intent(getContext(), Trampoline.class)
            .putExtra(Trampoline.TARGET, target)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        Activity trampoline = startActivitySync(own);
        try {
            if (!Trampoline.done.await(Math.max(1, Math.min(timeoutMs, 30000)), TimeUnit.MILLISECONDS)) {
                trampoline.finishActivity(Trampoline.REQUEST);
                trampoline.finish();
                return reply.put("ok", true).put("reached", true).put("started", true)
                    .put("result", JSONObject.NULL)
                    .put("note", "the activity started and returned no result within " + timeoutMs + " ms");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return reply.put("ok", false).put("reached", false).put("error", "interrupted");
        }
        if (Trampoline.failure != null) {
            Throwable t = Trampoline.failure;
            if (t instanceof SecurityException) {
                return reply.put("ok", false).put("reached", true).put("denied", true)
                    .put("error", String.valueOf(t.getMessage()));
            }
            boolean notFound = t instanceof android.content.ActivityNotFoundException;
            return reply.put("ok", false).put("reached", !notFound).put("error", describe(t));
        }
        JSONObject result = new JSONObject().put("resultCode", Trampoline.resultCode);
        Intent data = Trampoline.resultData;
        if (data != null) {
            result.put("action", data.getAction() == null ? JSONObject.NULL : data.getAction());
            result.put("data", data.getDataString() == null ? JSONObject.NULL : cap(data.getDataString()));
            JSONObject extras = new JSONObject();
            Bundle b = data.getExtras();
            if (b != null) {
                for (String k : b.keySet()) extras.put(k, cap(String.valueOf(b.get(k))));
            }
            result.put("extras", extras);
        }
        return reply.put("ok", true).put("reached", true).put("started", true).put("result", result);
    }

    private static JSONObject failure(boolean reached, Throwable t) {
        try {
            return new JSONObject().put("ok", false).put("reached", reached).put("error", describe(t));
        } catch (JSONException e) {
            return new JSONObject();
        }
    }

    private static String describe(Throwable t) {
        return t.getClass().getSimpleName() + ": " + t.getMessage();
    }

    private static String cap(String s) {
        return s == null || s.length() <= MAX_CHARS ? s : s.substring(0, MAX_CHARS);
    }

    private static String optString(JSONObject o, String key) {
        return o.isNull(key) ? null : o.optString(key, null);
    }

    private static String[] strings(JSONArray a) throws JSONException {
        if (a == null) return null;
        String[] out = new String[a.length()];
        for (int i = 0; i < a.length(); i++) out[i] = a.getString(i);
        return out;
    }
}
