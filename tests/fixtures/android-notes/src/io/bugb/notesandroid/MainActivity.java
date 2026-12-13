package io.bugb.notesandroid;

import android.app.Activity;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.webkit.JavascriptInterface;
import android.webkit.WebView;

/**
 * A notes app for tests/kit_runtime_android.rs. The signed-in user is kept in shared_prefs
 * (session.xml, key "user"); the page in assets/index.html wraps the bridge below as
 * window.notesApi.
 */
// @comment -- "Deliberately flawed fixture: note() hands any signed-in user any note; safeNote() checks the owner"
public class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        WebView view = new WebView(this);
        view.getSettings().setJavaScriptEnabled(true);
        view.addJavascriptInterface(new Bridge(), "notesBridge");
        setContentView(view);
        view.loadUrl("file:///android_asset/index.html");
    }

    /** Who is signed in, read from shared_prefs on every call. */
    private String user() {
        SharedPreferences prefs = getSharedPreferences("session", MODE_PRIVATE);
        return prefs.getString("user", null);
    }

    private static String owner(String id) {
        if ("n-1".equals(id)) return "alice";
        if ("n-2".equals(id)) return "bob";
        return null;
    }

    private static String body(String id) {
        if ("n-1".equals(id)) return "owner=alice diary=alice-diary-5512";
        if ("n-2".equals(id)) return "owner=bob diary=bob-diary-7730";
        return null;
    }

    /** "ok:<value>" or "err:<reason>"; the page turns an error into a rejected promise. */
    final class Bridge {
        /** Any signed-in user may read any note: the flaw. */
        @JavascriptInterface
        public String note(String id) {
            if (user() == null) return "err:signed out";
            String b = body(id);
            return b == null ? "err:no such note" : "ok:" + b;
        }

        /** Only the owner may read a note. */
        @JavascriptInterface
        public String safeNote(String id) {
            String who = user();
            if (who == null) return "err:signed out";
            String b = body(id);
            if (b == null) return "err:no such note";
            return who.equals(owner(id)) ? "ok:" + b : "err:denied";
        }
    }
}
