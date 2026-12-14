package io.bugb.cxgprobe;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import java.util.concurrent.CountDownLatch;

/**
 * Starts the target activity for its result, because only an activity can, and hands the
 * result (or why it could not start) back to {@link Probe}.
 */
// @comment -- "The trampoline is not exported: only the probe's own instrumentation starts it, and it forwards one intent the probe built"
public class Trampoline extends Activity {
    static final String TARGET = "io.bugb.cxgprobe.TARGET";
    static final int REQUEST = 1;

    static volatile CountDownLatch done = new CountDownLatch(1);
    static volatile int resultCode;
    static volatile Intent resultData;
    static volatile Throwable failure;

    static void reset() {
        done = new CountDownLatch(1);
        resultCode = 0;
        resultData = null;
        failure = null;
    }

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        if (state != null) return;
        Intent target = getIntent().getParcelableExtra(TARGET);
        try {
            startActivityForResult(target, REQUEST);
        } catch (RuntimeException e) {
            failure = e;
            done.countDown();
            finish();
        }
    }

    @Override
    protected void onActivityResult(int request, int code, Intent data) {
        if (request != REQUEST) return;
        resultCode = code;
        resultData = data;
        done.countDown();
        finish();
    }
}
