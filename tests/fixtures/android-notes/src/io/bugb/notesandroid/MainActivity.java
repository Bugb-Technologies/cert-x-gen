package io.bugb.notesandroid;

import android.app.Activity;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.webkit.JavascriptInterface;
import android.webkit.WebView;

/**
 * A notes app for tests/kit_runtime_android.rs. The page in assets/index.html wraps the bridge
 * below as window.notesApi.
 */
// @comment -- "Deliberately flawed fixture: note() hands any signed-in user any note; safeNote() checks the owner; signIn() keeps the password in clear where the build says to"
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

    /** "ok:<value>" or "err:<reason>"; the page turns an error into a rejected promise. */
    final class Bridge {
        /** Any signed-in user may read any note: the flaw. */
        @JavascriptInterface
        public String note(String id) {
            if (Notes.user(MainActivity.this) == null) return "err:signed out";
            String b = Notes.body(id);
            return b == null ? "err:no such note" : "ok:" + b;
        }

        /** Only the owner may read a note. */
        @JavascriptInterface
        public String safeNote(String id) {
            String who = Notes.user(MainActivity.this);
            if (who == null) return "err:signed out";
            String b = Notes.body(id);
            if (b == null) return "err:no such note";
            return who.equals(Notes.owner(id)) ? "ok:" + b : "err:denied";
        }

        /** Signs in as user; the flawed twin also keeps the password, in clear. */
        @JavascriptInterface
        public String signIn(String user, String password) {
            if (user == null || user.isEmpty() || password == null || password.isEmpty()) {
                return "err:user and password are required";
            }
            SharedPreferences.Editor session = Notes.session(MainActivity.this).edit();
            session.putString("user", user);
            if (Notes.keepsPassword(MainActivity.this)) session.putString("password", password);
            else session.remove("password");
            return session.commit() ? "ok:" + user : "err:could not save the session";
        }
    }
}
