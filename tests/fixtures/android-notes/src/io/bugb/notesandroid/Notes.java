package io.bugb.notesandroid;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;

/**
 * The notes and the session, shared by the WebView bridge and the content provider. The
 * signed-in user is shared_prefs session.xml, key "user".
 */
// @comment -- "Deliberately flawed fixture data for tests/kit_runtime_android.rs: two users' notes and the session both entry points read"
final class Notes {
    static final String[] IDS = {"n-1", "n-2"};

    private Notes() {}

    static SharedPreferences session(Context context) {
        return context.getSharedPreferences("session", Context.MODE_PRIVATE);
    }

    /** Who is signed in, read on every call; null when signed out. */
    static String user(Context context) {
        return session(context).getString("user", null);
    }

    static String owner(String id) {
        if ("n-1".equals(id)) return "alice";
        if ("n-2".equals(id)) return "bob";
        return null;
    }

    static String body(String id) {
        if ("n-1".equals(id)) return "owner=alice diary=alice-diary-5512";
        if ("n-2".equals(id)) return "owner=bob diary=bob-diary-7730";
        return null;
    }

    /** Whether this build keeps the password it is signed in with: the flawed twin does. */
    // @comment -- "the flawed twin keeps the sign-in password in clear in shared_prefs; the fixed twin keeps none"
    static boolean keepsPassword(Context context) {
        try {
            ApplicationInfo info = context.getPackageManager()
                .getApplicationInfo(context.getPackageName(), PackageManager.GET_META_DATA);
            return info.metaData != null && info.metaData.getBoolean("io.bugb.notes.keepPassword");
        } catch (PackageManager.NameNotFoundException e) {
            return false;
        }
    }
}
