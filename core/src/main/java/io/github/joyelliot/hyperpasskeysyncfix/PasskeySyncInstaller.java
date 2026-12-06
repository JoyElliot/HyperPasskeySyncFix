package io.github.joyelliot.hyperpasskeysyncfix;

import android.accounts.Account;
import android.app.Application;
import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Context;
import android.content.SyncResult;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Binder;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.Parcel;
import android.util.Log;

import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.concurrent.atomic.AtomicBoolean;

public final class PasskeySyncInstaller {
    static final String PASSWORDS = "com.miui.passwords";
    private static final String TAG = "XiaomiCloudSyncTest";
    private static final String CLOUD = PasskeyBridge.CLOUD;
    private static final String FIDO_ASM = "com.fido.asm";
    private static final String FIDO_CALLBACK = "com.miui.credential.ICredentialPassService";
    private static final String ACTIVE_BACKEND_KEY = "io.github.joyelliot.hyperpasskeysyncfix.activeBackend";
    private static final String LEGACY_ACTIVE_BACKEND_KEY = "dev.localtest.xiaomicloudsync.activeBackend";

    private final HookRuntime runtime;
    private final AtomicBoolean gateLogged = new AtomicBoolean();
    private final AtomicBoolean syncRequested = new AtomicBoolean();
    private volatile Handler mainHandler;
    // Accessed only by the debounced callback on the process main looper.
    private Account periodicAccount;
    private record ScheduledSync(Account account, SyncResult result) {}

    private final ThreadLocal<ScheduledSync> stockSync = new ThreadLocal<>();
    private final ThreadLocal<Account> legacyAccount = new ThreadLocal<>();
    // Cached dynamic field path from RequestEnv to its ThreadLocal token cache.
    private volatile Field[] tokenFieldChain;
    private volatile boolean tokenChainResolved;

    public PasskeySyncInstaller(HookRuntime runtime) {
        this.runtime = runtime;
    }

    public void onPackageReady(boolean firstPackage, String name, ClassLoader loader) {
        if (!firstPackage) {
            return;
        }

        String process = Application.getProcessName();
        boolean isCloudMain = CLOUD.equals(name) && CLOUD.equals(process);
        boolean isPasswordsSync = PASSWORDS.equals(name) && (PASSWORDS + ":sync").equals(process);
        boolean isPasswordsMain = PASSWORDS.equals(name) && PASSWORDS.equals(process);
        if (!isCloudMain && !isPasswordsSync && !isPasswordsMain) {
            return;
        }

        String backend = runtime.backendName();
        synchronized (System.getProperties()) {
            String existing = System.getProperty(ACTIVE_BACKEND_KEY);
            if (existing == null) {
                existing = System.getProperty(LEGACY_ACTIVE_BACKEND_KEY);
            }
            if (existing != null) {
                runtime.log(Log.WARN, TAG, "Passkey sync hooks already active via " + existing
                        + "; skipping " + backend + " in " + process);
                return;
            }
            System.setProperty(ACTIVE_BACKEND_KEY, backend);
            System.setProperty(LEGACY_ACTIVE_BACKEND_KEY, backend);
        }

        boolean activated = false;
        try (HookGroup hooks = new HookGroup()) {
            if (isCloudMain) {
                TargetResolver.CloudTargets targets = TargetResolver.resolveCloud(loader, runtime);
                registerCloudGate(targets, hooks);
                registerVersionReader(targets, hooks);
            } else if (isPasswordsSync) {
                TargetResolver.PasswordsSyncTargets targets = TargetResolver.resolvePasswordsSync(loader, runtime);
                registerPasskeySync(targets, hooks);
                registerNativeEvents(targets, hooks);
            } else {
                registerScheduling(loader, hooks);
            }
            hooks.activate();
            activated = true;
            runtime.log(Log.INFO, TAG, "Passkey sync hooks active in " + process + " (" + backend + ")");
        } catch (ReflectiveOperationException | IOException failure) {
            runtime.log(Log.WARN, TAG, "Incompatible hook targets in " + process + ": " + failure);
        } catch (RuntimeException | LinkageError failure) {
            logFailure("Hook setup in " + process, failure);
        } finally {
            if (!activated) {
                releaseBackend(backend);
            }
        }
    }

    private static void releaseBackend(String backend) {
        synchronized (System.getProperties()) {
            if (backend.equals(System.getProperty(ACTIVE_BACKEND_KEY))) {
                System.clearProperty(ACTIVE_BACKEND_KEY);
            }
            if (backend.equals(System.getProperty(LEGACY_ACTIVE_BACKEND_KEY))) {
                System.clearProperty(LEGACY_ACTIVE_BACKEND_KEY);
            }
        }
    }

    private void registerCloudGate(TargetResolver.CloudTargets targets, HookGroup hooks) {
        for (Method caller : targets.cloudGateDeopt()) {
            safeDeoptimize(caller);
        }
        hooks.intercept(targets.supportsFido(), chain -> {
            if (gateLogged.compareAndSet(false, true)) {
                runtime.log(Log.INFO, TAG, "Skipped modern FIDO initialization in CloudService");
            }
            return false;
        });
    }

    private void registerVersionReader(TargetResolver.CloudTargets targets, HookGroup hooks) {
        Method cloudApp = targets.cloudAppContext();
        Method account = targets.accountLookup();
        Method nativeService = targets.keyBagServiceGetter();
        Method nativeVersion = targets.keyBagMasterKeyVersion();

        hooks.intercept(targets.keyBoxOnTransact(), chain -> {
            if ((Integer) chain.getArg(0) != PasskeyBridge.TA_VERSION_TRANSACTION) {
                return chain.proceed();
            }
            Parcel input = (Parcel) chain.getArg(1);
            Parcel reply = (Parcel) chain.getArg(2);
            Context app = (Context) cloudApp.invoke(null);
            int caller = Binder.getCallingUid();
            if (reply == null || !callerIs(app, caller, PASSWORDS)
                    || app.getPackageManager().checkSignatures(android.os.Process.myUid(), caller)
                            != PackageManager.SIGNATURE_MATCH) {
                throw new SecurityException("Unauthorized KeyBox version request");
            }
            input.enforceInterface(PasskeyBridge.KEYBOX_DESCRIPTOR);
            input.enforceNoDataAvail();
            long identity = Binder.clearCallingIdentity();
            long version = 0;
            try {
                Account current = (Account) account.invoke(null, app);
                if (current != null) {
                    Object hardware = nativeService.invoke(null);
                    if (hardware != null) {
                        version = (Long) nativeVersion.invoke(hardware, current.name);
                    }
                }
            } catch (Exception | LinkageError failure) {
                logFailure("KeyBox version read", failure);
            } finally {
                Binder.restoreCallingIdentity(identity);
            }
            reply.writeNoException();
            reply.writeLong(version);
            return true;
        });
    }

    private void registerPasskeySync(TargetResolver.PasswordsSyncTargets targets, HookGroup hooks) {
        Method accountLookup = targets.accountLookup();
        Field app = targets.passwordsAppField();
        Method cloudEnvironment = targets.cloudEnvGetter();

        hooks.intercept(targets.onPerformSync(), chain -> {
            stockSync.set(new ScheduledSync((Account) chain.getArg(0), (SyncResult) chain.getArg(4)));
            try {
                return chain.proceed();
            } finally {
                stockSync.remove();
            }
        });
        hooks.intercept(accountLookup, chain -> {
            Object current = chain.proceed();
            Account expected = legacyAccount.get();
            if (expected != null && !expected.equals(current)) {
                throw new SecurityException("Xiaomi account changed during passkey sync");
            }
            return current;
        });
        for (Method caller : targets.deoptCallers()) {
            safeDeoptimize(caller);
        }

        hooks.intercept(targets.fidoSyncDownload(), chain -> {
            ScheduledSync run = stockSync.get();
            if (run != null && run.account != null && run.result != null) {
                SyncResult frameworkResult = run.result;
                try {
                    ThreadLocal<Object> requestToken = resolveRequestTokenCache(cloudEnvironment);
                    Object stockToken = requestToken != null ? requestToken.get() : null;
                    PasskeyBridge.Report report;
                    legacyAccount.set(run.account);
                    if (requestToken != null) {
                        requestToken.remove();
                    }
                    try {
                        PasskeyBridge bridge = new PasskeyBridge((Application) app.get(null), targets.bridgeTargets());
                        report = bridge.sync(run.account);
                    } finally {
                        legacyAccount.remove();
                        if (requestToken != null) {
                            requestToken.remove();
                            if (stockToken != null) {
                                requestToken.set(stockToken);
                            }
                        }
                    }
                    if (report != null) {
                        runtime.log(Log.INFO, TAG, "Legacy passkey sync uploaded=" + report.uploaded
                                + " restored=" + report.restored + " deleted=" + report.deleted
                                + " pending=" + report.pending + " received=" + report.received
                                + " conflicts=" + report.conflicts + " retry=" + report.retry);
                        frameworkResult.moreRecordsToGet |= report.morePages;
                        if (report.retry) {
                            frameworkResult.stats.numIoExceptions++;
                        }
                    }
                } catch (InterruptedException cancelled) {
                    Thread.currentThread().interrupt();
                } catch (Exception | LinkageError failure) {
                    frameworkResult.stats.numIoExceptions++;
                    logFailure("Legacy passkey sync", failure);
                }
            }
            return null;
        });
        // The device's legacy KeyBag ABI cannot service the modern FIDO sync path.
        // These three methods belong to FIDO only; the Passwords adapter remains native.
        hooks.intercept(targets.fidoSyncUpload(), chain -> null);
        hooks.intercept(targets.fidoSyncExpired(), chain -> null);
    }

    private ThreadLocal<Object> resolveRequestTokenCache(Method cloudEnvironment) {
        try {
            Object env = cloudEnvironment.invoke(null);
            if (env == null) return null;
            if (!tokenChainResolved) {
                Field[] discovered = TargetResolver.findThreadLocalFieldChain(env);
                if (discovered != null) {
                    tokenFieldChain = discovered;
                    tokenChainResolved = true;
                } else {
                    return null;
                }
            }
            Field[] chain = tokenFieldChain;
            return chain != null ? TargetResolver.readThreadLocal(env, chain) : null;
        } catch (Exception | LinkageError ignored) {
            return null;
        }
    }

    private void registerNativeEvents(TargetResolver.PasswordsSyncTargets targets, HookGroup hooks) {
        Method accountLookup = targets.accountLookup();
        Field appField = targets.passwordsAppField();
        hooks.intercept(targets.nativeCallbackOnTransact(), chain -> {
            if ((Integer) chain.getArg(0) != 1 || !(chain.getThisObject() instanceof Binder instance)
                    || !FIDO_CALLBACK.equals(instance.getInterfaceDescriptor())) {
                return chain.proceed();
            }
            Application app;
            try {
                app = (Application) appField.get(null);
                if (!callerIs(app, Binder.getCallingUid(), FIDO_ASM)) {
                    return chain.proceed();
                }
                noteNativeRemoval(app, accountLookup, (Parcel) chain.getArg(1));
            } catch (Exception failure) {
                logFailure("Native passkey event", failure);
                return chain.proceed();
            }
            Object result = chain.proceed();
            if (Boolean.TRUE.equals(result)) {
                requestSoon(app, accountLookup, true);
            }
            return result;
        });
    }

    private static void noteNativeRemoval(Application app, Method accountLookup, Parcel original) throws Exception {
        Parcel payload = Parcel.obtain();
        try {
            payload.appendFrom(original, 0, original.dataSize());
            payload.setDataPosition(original.dataPosition());
            payload.enforceInterface(FIDO_CALLBACK);
            if (payload.readByte() != 3) {
                return;
            }
            ArrayList<String> credentials = payload.createStringArrayList();
            Account account = (Account) accountLookup.invoke(null, app);
            if (account != null && credentials != null && !credentials.isEmpty()) {
                PasskeyBridge.noteNativeRemoval(app, account, credentials);
            }
        } finally {
            payload.recycle();
        }
    }

    private void registerScheduling(ClassLoader loader, HookGroup hooks) throws ReflectiveOperationException {
        Field instance = TargetResolver.resolvePasswordsAppField(loader);
        Method accountLookup = TargetResolver.xiaomiAccount(loader);
        hooks.intercept(TargetResolver.requiredMethod(instance.getDeclaringClass(), "onCreate", void.class), chain -> {
            Object result = chain.proceed();
            requestSoon((Application) chain.getThisObject(), accountLookup, false);
            return result;
        });
        Class<?> provider = loader.loadClass(PASSWORDS + ".datacenter.db.PrivacyDataProvider");
        Method update = TargetResolver.requiredMethod(provider, "update", int.class, Uri.class, ContentValues.class,
                String.class, String[].class);
        hooks.intercept(update, chain -> {
            Object result = chain.proceed();
            Uri uri = (Uri) chain.getArg(0);
            ContentValues values = (ContentValues) chain.getArg(1);
            if (result instanceof Integer count && count > 0 && uri != null && values != null
                    && "content://miui.autofill/fido_credential_summary_record".equals(uri.toString())
                    && values.containsKey("localStatus")) {
                try {
                    requestSoon((Application) instance.get(null), accountLookup, true);
                } catch (Exception failure) {
                    logFailure("Passkey management change", failure);
                }
            }
            return result;
        });
    }

    private void requestSoon(Application app, Method accountLookup, boolean immediate) {
        if (app == null || !syncRequested.compareAndSet(false, true)) {
            return;
        }
        mainHandler().postDelayed(() -> {
            syncRequested.set(false);
            try {
                Account current = (Account) accountLookup.invoke(null, app);
                if (current != null && ContentResolver.getMasterSyncAutomatically()
                        && ContentResolver.getSyncAutomatically(current, PasskeyBridge.AUTHORITY)) {
                    Bundle extras = PasskeyBridge.syncExtras();
                    if (!current.equals(periodicAccount)) {
                        ContentResolver.addPeriodicSync(current, PasskeyBridge.AUTHORITY, extras, 15 * 60L);
                        periodicAccount = current;
                    }
                    if (immediate || PasskeyBridge.shouldTriggerStartupSync(app)) {
                        ContentResolver.requestSync(current, PasskeyBridge.AUTHORITY, extras);
                    }
                } else {
                    periodicAccount = null;
                }
            } catch (Exception | LinkageError failure) {
                logFailure("Legacy passkey scheduling", failure);
            }
        }, 1500);
    }

    private Handler mainHandler() {
        Handler handler = mainHandler;
        if (handler == null) {
            handler = new Handler(Looper.getMainLooper());
            mainHandler = handler;
        }
        return handler;
    }

    private void safeDeoptimize(Method method) {
        try {
            runtime.deoptimize(method);
        } catch (RuntimeException | LinkageError failure) {
            runtime.log(Log.WARN, TAG, "Optional deoptimize skipped for " + method.getName() + ": " + failure);
        }
    }

    private static boolean callerIs(Context app, int uid, String packageName) throws PackageManager.NameNotFoundException {
        return app != null && app.getPackageManager().getPackageUid(packageName, 0) == uid;
    }

    private void logFailure(String operation, Throwable failure) {
        Throwable cause = failure instanceof InvocationTargetException ? failure.getCause() : failure;
        if (cause == null) {
            cause = failure;
        }
        runtime.log(Log.WARN, TAG, operation + " failed: " + cause.getClass().getSimpleName());
    }

    private final class HookGroup implements AutoCloseable {
        private final ArrayList<HookRuntime.Handle> handles = new ArrayList<>();
        private volatile boolean active;

        void intercept(Method method, HookRuntime.Hooker hooker) {
            HookRuntime.Handle handle = runtime.hook(method, chain -> active ? hooker.intercept(chain) : chain.proceed());
            if (handle == null) {
                throw new IllegalStateException("Hook installation failed for " + method);
            }
            handles.add(handle);
        }

        void activate() {
            active = true;
            handles.clear();
        }

        @Override
        public void close() {
            for (int index = handles.size() - 1; index >= 0; index--) {
                try {
                    handles.get(index).unhook();
                } catch (RuntimeException | LinkageError failure) {
                    logFailure("Removing inactive hook", failure);
                }
            }
        }
    }
}
