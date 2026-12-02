package dev.localtest.hpsf.probe;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.pm.ApplicationInfo;
import android.os.Bundle;
import android.os.Debug;
import android.os.Process;
import android.util.Log;

import java.io.IOException;

public final class Probe extends Instrumentation {
    private static int bodyCalls;
    private String expectedLoader;

    private static native boolean observedZygisk();
    private static native void arm();
    private static native int disarm();

    private static int sample(int value) {
        bodyCalls++;
        return value + 1;
    }

    @Override
    public void onCreate(Bundle arguments) {
        super.onCreate(arguments);
        expectedLoader = arguments == null ? null : arguments.getString("loader");
        start();
    }

    @Override
    public void onStart() {
        Bundle result = new Bundle();
        result.putInt("processBits", Process.is64Bit() ? 64 : 32);
        try {
            System.loadLibrary("hpsf_callback_probe");
            String loader = observedZygisk() ? "zygisk" : "absent";
            result.putString("loader", loader);
            if (!loader.equals(expectedLoader)) {
                throw new AssertionError("Expected loader=" + expectedLoader + ", observed " + loader);
            }
            ApplicationInfo info = getTargetContext().getApplicationInfo();
            if ((info.flags & ApplicationInfo.FLAG_DEBUGGABLE) == 0) {
                checkNonDebuggable(result);
            } else {
                checkCallbacks(result);
            }
            result.putString("outcome", "PASS");
            finish(Activity.RESULT_OK, result);
        } catch (Throwable failure) {
            result.putString("outcome", "FAIL");
            result.putString("error", Log.getStackTraceString(failure));
            finish(Activity.RESULT_CANCELED, result);
        }
    }

    private static void attach() throws IOException {
        Debug.attachJvmtiAgent("libhpsf_callback_probe.so", null, Probe.class.getClassLoader());
    }

    private void checkNonDebuggable(Bundle result) throws IOException {
        try {
            attach();
        } catch (SecurityException denied) {
            result.putString("attach", denied.toString());
            return;
        }
        throw new AssertionError("Non-debuggable control accepted a JVMTI agent");
    }

    private void checkCallbacks(Bundle result) throws IOException {
        for (int i = 0; i < 20000; i++) sample(i);
        bodyCalls = 0;
        attach();
        arm();
        int first, firstCalls, second, secondCalls, hitCount;
        try {
            first = sample(41);
            firstCalls = bodyCalls;
            second = sample(41);
            secondCalls = bodyCalls;
        } finally {
            hitCount = disarm();
        }
        int restored = sample(41);
        String observed = first + "/" + second + "/" + restored + ", bodyCalls=" +
                firstCalls + "/" + secondCalls + "/" + bodyCalls + ", hits=" + hitCount;
        result.putString("observed", observed);
        if (first != 42 || second != 73 || restored != 42 ||
                firstCalls != 1 || secondCalls != 1 || bodyCalls != 2 || hitCount != 2) {
            throw new AssertionError(observed);
        }
    }
}
