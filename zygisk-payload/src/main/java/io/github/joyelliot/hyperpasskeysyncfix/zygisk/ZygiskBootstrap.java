package io.github.joyelliot.hyperpasskeysyncfix.zygisk;

import android.annotation.SuppressLint;
import android.util.Log;

import io.github.joyelliot.hyperpasskeysyncfix.HookRuntime;
import io.github.joyelliot.hyperpasskeysyncfix.PasskeySyncInstaller;

import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

public final class ZygiskBootstrap {
    private static final String TAG = "XiaomiCloudSyncTest";
    private static final Object[] EMPTY_ARGS = new Object[0];
    private static final Method CALLBACK_METHOD;

    static {
        try {
            CALLBACK_METHOD = HookEntry.class.getDeclaredMethod("callback", Object[].class);
        } catch (NoSuchMethodException impossible) {
            throw new ExceptionInInitializerError(impossible);
        }
    }

    private ZygiskBootstrap() {}

    private static native Method nativeHook(Method target, Object hooker, Method callback);
    private static native boolean nativeUnhook(Method target);
    private static native boolean nativeDeoptimize(Method method);

    @SuppressLint({"PrivateApi", "DiscouragedPrivateApi", "SoonBlockedPrivateApi"})
    public static void bootstrap(String expectedPackage) {
        ZygiskRuntime runtime = new ZygiskRuntime();
        try {
            Class<?> loadedApk = Class.forName("android.app.LoadedApk");
            Method createClassLoader = loadedApk.getDeclaredMethod("createOrUpdateClassLoaderLocked", List.class);
            Field packageNameField = loadedApk.getDeclaredField("mPackageName");
            Field classLoaderField = loadedApk.getDeclaredField("mClassLoader");
            packageNameField.setAccessible(true);
            classLoaderField.setAccessible(true);

            deoptimizeIfPresent(runtime, loadedApk, "getClassLoader");
            deoptimizeIfPresent(runtime, loadedApk, "getDefaultClassLoader");

            AtomicBoolean initialized = new AtomicBoolean();
            HookRuntime.Handle handle = runtime.hook(createClassLoader, chain -> {
                Object result = chain.proceed();
                if (!initialized.get()) {
                    Object self = chain.getThisObject();
                    String pkg = (String) packageNameField.get(self);
                    ClassLoader loader = (ClassLoader) classLoaderField.get(self);
                    if (expectedPackage.equals(pkg) && loader != null && initialized.compareAndSet(false, true)) {
                        new PasskeySyncInstaller(runtime).onPackageReady(true, pkg, loader);
                    }
                }
                return result;
            });
            if (handle == null) {
                runtime.log(Log.WARN, TAG, "Zygisk bootstrap failed to hook LoadedApk");
            }
        } catch (Throwable failure) {
            runtime.log(Log.WARN, TAG, "Zygisk bootstrap failed: " + failure);
        }
    }

    private static void deoptimizeIfPresent(HookRuntime runtime, Class<?> type, String name, Class<?>... params) {
        try {
            runtime.deoptimize(type.getDeclaredMethod(name, params));
        } catch (NoSuchMethodException ignored) {
        }
    }

    public static final class HookEntry {
        private final boolean isStatic;
        private final HookRuntime.Hooker hooker;
        private volatile Method backup;
        private boolean failed;

        HookEntry(boolean isStatic, HookRuntime.Hooker hooker) {
            this.isStatic = isStatic;
            this.hooker = hooker;
        }

        void setBackup(Method backup) {
            synchronized (this) {
                this.backup = backup;
                notifyAll();
            }
        }

        void fail() {
            synchronized (this) {
                this.failed = true;
                notifyAll();
            }
        }

        private Method awaitBackup() {
            Method current = backup;
            if (current != null) {
                return current;
            }
            synchronized (this) {
                while (backup == null && !failed) {
                    try {
                        wait();
                    } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                        throw new IllegalStateException("Interrupted waiting for hook backup", interrupted);
                    }
                }
                if (backup == null) {
                    throw new IllegalStateException("Hook backup unavailable");
                }
                return backup;
            }
        }

        public Object callback(Object[] args) throws Throwable {
            final Object[] safeArgs = args != null ? args : EMPTY_ARGS;
            final Object receiver = isStatic ? null : safeArgs[0];
            final int offset = isStatic ? 0 : 1;
            final Method original = awaitBackup();
            return hooker.intercept(new HookRuntime.Chain() {
                @Override
                public Object getThisObject() {
                    return receiver;
                }

                @Override
                public Object getArg(int index) {
                    return safeArgs[offset + index];
                }

                @Override
                public Object proceed() throws Throwable {
                    Object[] callArgs;
                    if (isStatic) {
                        callArgs = safeArgs;
                    } else if (safeArgs.length <= 1) {
                        callArgs = EMPTY_ARGS;
                    } else if (safeArgs.length == 2) {
                        callArgs = new Object[]{safeArgs[1]};
                    } else {
                        callArgs = Arrays.copyOfRange(safeArgs, 1, safeArgs.length);
                    }
                    try {
                        return original.invoke(receiver, callArgs);
                    } catch (InvocationTargetException failure) {
                        Throwable cause = failure.getTargetException();
                        throw cause != null ? cause : failure;
                    }
                }
            });
        }
    }

    private static final class ZygiskRuntime implements HookRuntime {
        @Override
        public Handle hook(Method method, Hooker hooker) {
            HookEntry entry = new HookEntry(Modifier.isStatic(method.getModifiers()), hooker);
            Method backup = nativeHook(method, entry, CALLBACK_METHOD);
            if (backup == null) {
                entry.fail();
                return null;
            }
            backup.setAccessible(true);
            entry.setBackup(backup);
            return () -> nativeUnhook(method);
        }

        @Override
        public void deoptimize(Method method) {
            if (!nativeDeoptimize(method)) {
                log(Log.WARN, TAG, "Deoptimize failed for " + method);
            }
        }

        @Override
        public void log(int priority, String tag, String message) {
            Log.println(priority, tag, message);
        }

        @Override
        public String backendName() {
            return "zygisk";
        }
    }
}
