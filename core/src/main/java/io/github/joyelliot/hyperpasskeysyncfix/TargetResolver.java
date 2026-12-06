package io.github.joyelliot.hyperpasskeysyncfix;

import android.accounts.Account;
import android.annotation.SuppressLint;
import android.app.Application;
import android.content.ContentProviderClient;
import android.content.Context;
import android.content.SyncResult;
import android.os.Bundle;
import android.os.Parcel;
import android.os.Parcelable;
import android.os.Process;
import android.util.Log;

import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Properties;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Resolves obfuscated hook and reflection targets dynamically across target APK versions
 * and caches the resolved mapping per APK fingerprint (path, size, lastModified).
 */
final class TargetResolver {
    private static final String TAG = "XiaomiCloudSyncTest";
    private static final int CACHE_SCHEMA = 2;
    private static final Pattern ZIP_PATH_PATTERN = Pattern.compile("zip file \"([^\"]+\\.apk)\"");

    record CloudTargets(
            Method supportsFido,
            List<Method> cloudGateDeopt,
            Method keyBoxOnTransact,
            Method cloudAppContext,
            Method accountLookup,
            Method keyBagServiceGetter,
            Method keyBagMasterKeyVersion
    ) {}

    record PasswordsSyncTargets(
            Method accountLookup,
            Field passwordsAppField,
            Method onPerformSync,
            Method fidoSyncUpload,
            Method fidoSyncDownload,
            Method fidoSyncExpired,
            Method cloudEnvGetter,
            List<Method> deoptCallers,
            Method nativeCallbackOnTransact,
            PasskeyBridge.Targets bridgeTargets
    ) {}

    private TargetResolver() {}

    static CloudTargets resolveCloud(ClassLoader loader, HookRuntime runtime) throws ReflectiveOperationException, IOException {
        File apk = locateApk(loader, PasskeyBridge.CLOUD);
        Properties cached = loadCache(PasskeyBridge.CLOUD, "cloud", apk);
        if (cached != null) {
            try {
                CloudTargets hit = hydrateCloud(loader, cached);
                runtime.log(Log.DEBUG, TAG, "Loaded cached CloudService hook targets");
                return hit;
            } catch (ReflectiveOperationException ignored) {
                // Cache stale or corrupted; fall through to live DEX scan.
            }
        }

        if (apk == null) {
            throw new IOException("Unable to locate APK for " + PasskeyBridge.CLOUD);
        }
        long startNs = System.nanoTime();
        List<DexScanner.Query> queries = List.of(
                DexScanner.Query.byStrings("gateCaller1", "(Landroid/content/Context;)V", false,
                        "importPassKeyAppKeyToTA failed: "),
                DexScanner.Query.byStrings("supportsFido", "()Z", false,
                        "persist.vendor.sys.pay.fido2pass", "isSupportPasskey: "),
                DexScanner.Query.byStrings("gateCaller2", "(Landroid/content/Context;Ljava/lang/String;)Z", true,
                        "isSupportKeyBox failed, ", "support_passkeeper"),
                DexScanner.Query.byStrings("keyBagGetter",
                        "()Lvendor/xiaomi/hardware/mikeybag/IMiKeyBagService;", true,
                        "enter getKeybagService")
        );
        DexScanner.ScanResult scan = DexScanner.scanApk(apk, queries, List.of(), null);

        DexScanner.MethodRef gateCaller1 = singleOptional(scan, "gateCaller1");
        DexScanner.MethodRef supportsFido = pickSupportsFido(scan.matchedMethods().get("supportsFido"), gateCaller1);
        DexScanner.MethodRef gateCaller2 = singleOptional(scan, "gateCaller2");
        DexScanner.MethodRef keyBagGetter = singleRequired(scan, "keyBagGetter");

        Properties props = new Properties();
        props.setProperty("supportsFido", encodeMethod(supportsFido));
        if (gateCaller1 != null) props.setProperty("gateCaller1", encodeMethod(gateCaller1));
        if (gateCaller2 != null) props.setProperty("gateCaller2", encodeMethod(gateCaller2));
        props.setProperty("keyBagGetter", encodeMethod(keyBagGetter));

        CloudTargets targets = hydrateCloud(loader, props);
        saveCache(PasskeyBridge.CLOUD, "cloud", apk, props);
        long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;
        runtime.log(Log.INFO, TAG, "Resolved CloudService targets via DEX scan in " + elapsedMs + "ms");
        return targets;
    }

    private static DexScanner.MethodRef pickSupportsFido(List<DexScanner.MethodRef> candidates,
                                                         DexScanner.MethodRef gateCaller1) throws NoSuchMethodException {
        if (candidates == null || candidates.isEmpty()) {
            throw new NoSuchMethodException("supportsFido anchor not found");
        }
        if (candidates.size() == 1) {
            return candidates.get(0);
        }
        if (gateCaller1 != null) {
            for (DexScanner.MethodRef ref : candidates) {
                if (gateCaller1.className().equals(ref.className())) {
                    return ref;
                }
            }
        }
        throw new NoSuchMethodException("Ambiguous supportsFido candidates: " + candidates.size());
    }

    private static DexScanner.MethodRef pickCloudEnvGetter(List<DexScanner.MethodRef> candidates,
                                                           DexScanner.MethodRef reqEnvToken,
                                                           DexScanner.MethodRef reqEnvUserId)
            throws NoSuchMethodException {
        if (candidates == null || candidates.isEmpty()) {
            throw new NoSuchMethodException("cloudEnvGetter anchor not found");
        }
        if (candidates.size() == 1) {
            return candidates.get(0);
        }
        String expectedReturnClass = reqEnvToken != null ? reqEnvToken.className()
                : (reqEnvUserId != null ? reqEnvUserId.className() : null);
        if (expectedReturnClass != null) {
            DexScanner.MethodRef match = null;
            for (DexScanner.MethodRef ref : candidates) {
                int close = ref.descriptor().indexOf(')');
                if (close >= 0) {
                    String retClass = DexScanner.descriptorToClassName(ref.descriptor().substring(close + 1));
                    if (expectedReturnClass.equals(retClass)) {
                        if (match != null) {
                            throw new NoSuchMethodException("Ambiguous cloudEnvGetter return matches");
                        }
                        match = ref;
                    }
                }
            }
            if (match != null) {
                return match;
            }
        }
        throw new NoSuchMethodException("Ambiguous cloudEnvGetter candidates: " + candidates.size());
    }

    private static CloudTargets hydrateCloud(ClassLoader loader, Properties props) throws ReflectiveOperationException {
        Method supportsFido = resolveMethod(loader, props.getProperty("supportsFido"), boolean.class);
        ArrayList<Method> deopts = new ArrayList<>(2);
        addOptionalMethod(deopts, loader, props.getProperty("gateCaller1"), void.class, Context.class);
        addOptionalMethod(deopts, loader, props.getProperty("gateCaller2"), boolean.class, Context.class, String.class);

        Class<?> stub = loader.loadClass(PasskeyBridge.KEYBOX_DESCRIPTOR + "$Stub");
        Method keyBoxOnTransact = requiredMethod(stub, "onTransact", boolean.class,
                int.class, Parcel.class, Parcel.class, int.class);
        Method cloudAppContext = resolveCloudAppContext(loader);
        Method accountLookup = xiaomiAccount(loader);

        Class<?> keyBag = loader.loadClass("vendor.xiaomi.hardware.mikeybag.IMiKeyBagService");
        Method keyBagGetter = resolveMethod(loader, props.getProperty("keyBagGetter"), keyBag);
        if (!Modifier.isStatic(keyBagGetter.getModifiers())) {
            throw new NoSuchMethodException(keyBagGetter.toString());
        }
        Method keyBagVersion = keyBag.getMethod("getMasterKeyVersion", String.class);
        if (keyBagVersion.getReturnType() != long.class || Modifier.isStatic(keyBagVersion.getModifiers())) {
            throw new NoSuchMethodException(keyBagVersion.toString());
        }
        return new CloudTargets(supportsFido, deopts, keyBoxOnTransact, cloudAppContext,
                accountLookup, keyBagGetter, keyBagVersion);
    }

    static PasswordsSyncTargets resolvePasswordsSync(ClassLoader loader, HookRuntime runtime)
            throws ReflectiveOperationException, IOException {
        File apk = locateApk(loader, PasskeySyncInstaller.PASSWORDS);
        Properties cached = loadCache(PasskeySyncInstaller.PASSWORDS, "sync", apk);
        if (cached != null) {
            try {
                PasswordsSyncTargets hit = hydratePasswordsSync(loader, cached);
                runtime.log(Log.DEBUG, TAG, "Loaded cached MiuiPasswords sync hook targets");
                return hit;
            } catch (ReflectiveOperationException ignored) {
                // Cache stale or corrupted; fall through to live DEX scan.
            }
        }

        if (apk == null) {
            throw new IOException("Unable to locate APK for " + PasskeySyncInstaller.PASSWORDS);
        }
        long startNs = System.nanoTime();
        List<DexScanner.Query> queries = List.of(
                DexScanner.Query.byStrings("fidoUpload", "()V", false,
                        "-----------> start sync FIDO to SERVER <-----------"),
                DexScanner.Query.byStrings("fidoDownload", "()V", false,
                        "-----------> start sync FIDO to LOCAL <-----------"),
                DexScanner.Query.byStrings("fidoExpired", "()V", false,
                        "-----------> start schedule expired fido <-----------"),
                DexScanner.Query.byStrings("switchEnabled", "()Z", true,
                        "DATA_MANAGERPasswordHelper", "isSyncSwitchOn error = "),
                DexScanner.Query.byStringsAnyReturn("pdcRequest",
                        "(Ljava/lang/String;Ljava/util/HashMap;Z)", true,
                        "Pdc4Utils", "requestServer started at "),
                DexScanner.Query.byStringsAnyReturn("cloudEnvGetter", "()", true,
                        "RequestEnv has not been initialized yet, please call Request.setRequestEnv(RequestEnv) first!"),
                DexScanner.Query.byStringsAnyReturn("reqEnvToken", "()", false,
                        "RequestEvnCompat_V18", "Account is null when getting service token"),
                DexScanner.Query.byStrings("reqEnvUserId", "()Ljava/lang/String;", false,
                        "RequestEvnCompat_V18", "encrypted_user_id"),
                DexScanner.Query.byStrings("reqEnvPurge", "()V", false,
                        "last_purge_sync_time", "sync purged record not allowed!")
        );

        String syncAdapterSuper = "Landroid/content/AbstractThreadedSyncAdapter;";
        String credServiceParam = "Lcom/miui/passwords/password/fido/CredentialPassService;";
        DexScanner.ScanResult scan = DexScanner.scanApk(apk, queries, List.of(syncAdapterSuper), credServiceParam);

        List<String> syncAdapters = scan.subclassesBySuper().get(syncAdapterSuper);
        String syncAdapterClass = pickSyncAdapterClass(loader, syncAdapters);
        String syncAdapterSubClasses = findSyncAdapterBundleDeopts(apk, syncAdapterClass);

        DexScanner.MethodRef fidoUpload = singleRequired(scan, "fidoUpload");
        DexScanner.MethodRef fidoDownload = singleRequired(scan, "fidoDownload");
        DexScanner.MethodRef fidoExpired = singleRequired(scan, "fidoExpired");
        DexScanner.MethodRef switchEnabled = singleRequired(scan, "switchEnabled");
        DexScanner.MethodRef pdcRequest = singleRequired(scan, "pdcRequest");
        DexScanner.MethodRef reqEnvToken = singleOptional(scan, "reqEnvToken");
        DexScanner.MethodRef reqEnvUserId = singleOptional(scan, "reqEnvUserId");
        DexScanner.MethodRef cloudEnvGetter = pickCloudEnvGetter(
                scan.matchedMethods().get("cloudEnvGetter"), reqEnvToken, reqEnvUserId);
        String envClass = returnClassName(cloudEnvGetter);
        DexScanner.MethodRef reqEnvPurge = pickOnClassOptional(scan.matchedMethods().get("reqEnvPurge"), envClass);

        List<String> binderClasses = scan.binderClassesWithParamCtor();
        if (binderClasses.size() != 1) {
            throw new NoSuchMethodException("Expected 1 CredentialPassService Binder stub, found " + binderClasses.size());
        }

        Properties props = new Properties();
        props.setProperty("syncAdapterClass", syncAdapterClass);
        if (syncAdapterSubClasses != null) props.setProperty("syncAdapterDeopts", syncAdapterSubClasses);
        props.setProperty("fidoUpload", encodeMethod(fidoUpload));
        props.setProperty("fidoDownload", encodeMethod(fidoDownload));
        props.setProperty("fidoExpired", encodeMethod(fidoExpired));
        props.setProperty("switchEnabled", encodeMethod(switchEnabled));
        props.setProperty("pdcRequest", encodeMethod(pdcRequest));
        props.setProperty("cloudEnvGetter", encodeMethod(cloudEnvGetter));
        if (reqEnvToken != null) props.setProperty("reqEnvToken", encodeMethod(reqEnvToken));
        if (reqEnvUserId != null) props.setProperty("reqEnvUserId", encodeMethod(reqEnvUserId));
        if (reqEnvPurge != null) props.setProperty("reqEnvPurge", encodeMethod(reqEnvPurge));
        props.setProperty("nativeCallbackClass", binderClasses.get(0));

        PasswordsSyncTargets targets = hydratePasswordsSync(loader, props);
        saveCache(PasskeySyncInstaller.PASSWORDS, "sync", apk, props);
        long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;
        runtime.log(Log.INFO, TAG, "Resolved MiuiPasswords sync targets via DEX scan in " + elapsedMs + "ms");
        return targets;
    }

    private static String pickSyncAdapterClass(ClassLoader loader, List<String> candidates)
            throws ReflectiveOperationException {
        if (candidates == null || candidates.isEmpty()) {
            throw new NoSuchMethodException("No AbstractThreadedSyncAdapter subclass found");
        }
        String matched = null;
        for (String name : candidates) {
            Class<?> cls = loader.loadClass(name);
            try {
                requiredMethod(cls, "onPerformSync", void.class,
                        Account.class, Bundle.class, String.class, ContentProviderClient.class, SyncResult.class);
                if (matched != null) {
                    throw new NoSuchMethodException("Multiple AbstractThreadedSyncAdapter subclasses declare onPerformSync");
                }
                matched = name;
            } catch (NoSuchMethodException ignored) {
            }
        }
        if (matched == null) {
            throw new NoSuchMethodException("No AbstractThreadedSyncAdapter subclass overrides onPerformSync");
        }
        return matched;
    }

    private static String returnClassName(DexScanner.MethodRef ref) {
        int close = ref.descriptor().indexOf(')');
        return close >= 0 ? DexScanner.descriptorToClassName(ref.descriptor().substring(close + 1)) : null;
    }

    private static DexScanner.MethodRef pickOnClassOptional(List<DexScanner.MethodRef> candidates, String className) {
        if (candidates == null || candidates.isEmpty()) return null;
        if (candidates.size() == 1) return candidates.get(0);
        if (className != null) {
            DexScanner.MethodRef match = null;
            for (DexScanner.MethodRef ref : candidates) {
                if (className.equals(ref.className())) {
                    if (match != null) return null;
                    match = ref;
                }
            }
            return match;
        }
        return null;
    }

    private static String findSyncAdapterBundleDeopts(File apk, String syncAdapterClass) throws IOException {
        String superDesc = "L" + syncAdapterClass.replace('.', '/') + ";";
        DexScanner.ScanResult subScan = DexScanner.scanApk(apk, List.of(), List.of(superDesc), null);
        List<String> subs = subScan.subclassesBySuper().get(superDesc);
        if (subs == null || subs.isEmpty()) {
            return null;
        }
        return String.join(",", subs);
    }

    private static PasswordsSyncTargets hydratePasswordsSync(ClassLoader loader, Properties props)
            throws ReflectiveOperationException {
        Method accountLookup = xiaomiAccount(loader);
        Field passwordsAppField = resolvePasswordsAppField(loader);

        Class<?> syncAdapterCls = loader.loadClass(requireProp(props, "syncAdapterClass"));
        Method onPerformSync = requiredMethod(syncAdapterCls, "onPerformSync", void.class,
                Account.class, Bundle.class, String.class, ContentProviderClient.class, SyncResult.class);

        Method fidoUpload = resolveMethod(loader, props.getProperty("fidoUpload"), void.class);
        Method fidoDownload = resolveMethod(loader, props.getProperty("fidoDownload"), void.class);
        Method fidoExpired = resolveMethod(loader, props.getProperty("fidoExpired"), void.class);

        Method switchEnabled = resolveMethod(loader, props.getProperty("switchEnabled"), boolean.class);
        if (!Modifier.isStatic(switchEnabled.getModifiers())) {
            throw new NoSuchMethodException(switchEnabled.toString());
        }

        Method pdcRequest = resolveMethodAnyReturn(loader, props.getProperty("pdcRequest"),
                String.class, HashMap.class, boolean.class);
        if (!Modifier.isStatic(pdcRequest.getModifiers())) {
            throw new NoSuchMethodException(pdcRequest.toString());
        }
        Class<?> responseClass = pdcRequest.getReturnType();
        Field successField = uniqueInstanceField(responseClass, boolean.class);
        Field dataField = uniqueInstanceField(responseClass, JSONObject.class);
        LegacyPdc pdc = new LegacyPdc(pdcRequest, successField, dataField);

        Class<?> keyInfo = loader.loadClass("com.xiaomi.micloudkeybag.KeyBagKeyInfo");
        Field keyInfoCreator = keyInfo.getField("CREATOR");
        if (!Modifier.isStatic(keyInfoCreator.getModifiers())
                || !Parcelable.Creator.class.isAssignableFrom(keyInfoCreator.getType())) {
            throw new NoSuchFieldException("KeyBagKeyInfo.CREATOR");
        }
        Field keyInfoVersion = uniqueInstanceField(keyInfo, long.class);
        PasskeyBridge.Targets bridgeTargets = new PasskeyBridge.Targets(
                accountLookup, switchEnabled, pdc, keyInfoCreator, keyInfoVersion);

        Method cloudEnvGetter = resolveMethodAnyReturn(loader, props.getProperty("cloudEnvGetter"));
        if (!Modifier.isStatic(cloudEnvGetter.getModifiers()) || cloudEnvGetter.getReturnType().isPrimitive()) {
            throw new NoSuchMethodException(cloudEnvGetter.toString());
        }

        ArrayList<Method> deopts = new ArrayList<>(4);
        addOptionalMethodAnyReturn(deopts, loader, props.getProperty("reqEnvToken"));
        addOptionalMethod(deopts, loader, props.getProperty("reqEnvUserId"), String.class);
        addOptionalMethod(deopts, loader, props.getProperty("reqEnvPurge"), void.class);
        String syncSubClsNames = props.getProperty("syncAdapterDeopts");
        if (syncSubClsNames != null && !syncSubClsNames.isEmpty()) {
            for (String subName : syncSubClsNames.split(",")) {
                if (subName.isEmpty()) continue;
                try {
                    Class<?> subCls = loader.loadClass(subName);
                    for (Method m : subCls.getDeclaredMethods()) {
                        if (m.getReturnType() == void.class && m.getParameterCount() == 1
                                && m.getParameterTypes()[0] == Bundle.class) {
                            deopts.add(m);
                        }
                    }
                } catch (ReflectiveOperationException ignored) {
                }
            }
        }

        Class<?> callbackCls = loader.loadClass(requireProp(props, "nativeCallbackClass"));
        Method nativeCallbackOnTransact = requiredMethod(callbackCls, "onTransact", boolean.class,
                int.class, Parcel.class, Parcel.class, int.class);

        return new PasswordsSyncTargets(
                accountLookup, passwordsAppField, onPerformSync,
                fidoUpload, fidoDownload, fidoExpired,
                cloudEnvGetter, deopts, nativeCallbackOnTransact, bridgeTargets);
    }

    static Method resolveCloudAppContext(ClassLoader loader) throws ReflectiveOperationException {
        try {
            Class<?> cloudApp = loader.loadClass(PasskeyBridge.CLOUD + ".CloudApp");
            Method match = null;
            for (Method m : cloudApp.getDeclaredMethods()) {
                if (Modifier.isStatic(m.getModifiers()) && m.getParameterCount() == 0
                        && Context.class.isAssignableFrom(m.getReturnType())) {
                    if (match != null) {
                        match = null;
                        break;
                    }
                    match = m;
                }
            }
            if (match != null) {
                match.setAccessible(true);
                return match;
            }
        } catch (ReflectiveOperationException ignored) {
        }
        // Fallback to standard ActivityThread.currentApplication().
        @SuppressLint("PrivateApi")
        Class<?> activityThread = Class.forName("android.app.ActivityThread");
        Method currentApp = activityThread.getDeclaredMethod("currentApplication");
        currentApp.setAccessible(true);
        return currentApp;
    }

    static Field resolvePasswordsAppField(ClassLoader loader) throws ReflectiveOperationException {
        Class<?> passwordsApp = loader.loadClass(PasskeySyncInstaller.PASSWORDS + ".PasswordsApp");
        Field match = null;
        for (Field f : passwordsApp.getDeclaredFields()) {
            if (Modifier.isStatic(f.getModifiers()) && Application.class.isAssignableFrom(f.getType())) {
                if (match != null) {
                    throw new NoSuchFieldException("Multiple static Application fields in PasswordsApp");
                }
                match = f;
            }
        }
        if (match == null) {
            throw new NoSuchFieldException("No static Application field in PasswordsApp");
        }
        match.setAccessible(true);
        return match;
    }

    static Method xiaomiAccount(ClassLoader loader) throws ReflectiveOperationException {
        Method method = loader.loadClass("miui.accounts.ExtraAccountManager")
                .getMethod("getXiaomiAccount", Context.class);
        if (!Modifier.isStatic(method.getModifiers()) || !Account.class.isAssignableFrom(method.getReturnType())) {
            throw new NoSuchMethodException(method.toString());
        }
        return method;
    }

    /**
     * Dynamically discovers the path of fields from RequestEnv to its cached ThreadLocal token
     * without relying on obfuscated field names.
     */
    static Field[] findThreadLocalFieldChain(Object root) {
        if (root == null) return null;
        IdentityHashMap<Object, Boolean> visited = new IdentityHashMap<>();
        ArrayList<Field> path = new ArrayList<>(4);
        if (dfsThreadLocal(root, 0, visited, path)) {
            return path.toArray(new Field[0]);
        }
        return null;
    }

    private static boolean dfsThreadLocal(Object obj, int depth,
                                          IdentityHashMap<Object, Boolean> visited,
                                          ArrayList<Field> path) {
        if (obj == null || depth > 3 || visited.put(obj, Boolean.TRUE) != null) {
            return false;
        }
        Class<?> cls = obj.getClass();
        String pkg = cls.getName();
        if (pkg.startsWith("java.") || pkg.startsWith("android.") || pkg.startsWith("dalvik.")) {
            return false;
        }
        for (Class<?> cur = cls; cur != null && cur != Object.class; cur = cur.getSuperclass()) {
            for (Field f : cur.getDeclaredFields()) {
                if (Modifier.isStatic(f.getModifiers()) || f.getType().isPrimitive()) continue;
                try {
                    f.setAccessible(true);
                    Object val = f.get(obj);
                    if (val == null) continue;
                    path.add(f);
                    if (val instanceof ThreadLocal<?>) {
                        return true;
                    }
                    if (depth < 3 && dfsThreadLocal(val, depth + 1, visited, path)) {
                        return true;
                    }
                    path.remove(path.size() - 1);
                } catch (IllegalAccessException | RuntimeException ignored) {
                }
            }
        }
        return false;
    }

    @SuppressWarnings("unchecked")
    static ThreadLocal<Object> readThreadLocal(Object root, Field[] chain) throws IllegalAccessException {
        Object cur = root;
        for (Field f : chain) {
            if (cur == null) return null;
            cur = f.get(cur);
        }
        return cur instanceof ThreadLocal<?> tl ? (ThreadLocal<Object>) tl : null;
    }

    private static Field uniqueInstanceField(Class<?> cls, Class<?> exactType) throws NoSuchFieldException {
        Field match = null;
        for (Field f : cls.getDeclaredFields()) {
            if (!Modifier.isStatic(f.getModifiers()) && f.getType() == exactType) {
                if (match != null) {
                    throw new NoSuchFieldException("Multiple " + exactType.getSimpleName() + " fields in " + cls.getName());
                }
                match = f;
            }
        }
        if (match == null) {
            throw new NoSuchFieldException("No " + exactType.getSimpleName() + " field in " + cls.getName());
        }
        match.setAccessible(true);
        return match;
    }

    private static DexScanner.MethodRef singleRequired(DexScanner.ScanResult scan, String key)
            throws NoSuchMethodException {
        List<DexScanner.MethodRef> list = scan.matchedMethods().get(key);
        if (list == null || list.size() != 1) {
            throw new NoSuchMethodException("Anchor '" + key + "' expected 1 match, found "
                    + (list == null ? 0 : list.size()));
        }
        return list.get(0);
    }

    private static DexScanner.MethodRef singleOptional(DexScanner.ScanResult scan, String key) {
        List<DexScanner.MethodRef> list = scan.matchedMethods().get(key);
        return list != null && list.size() == 1 ? list.get(0) : null;
    }

    private static String encodeMethod(DexScanner.MethodRef ref) {
        return ref.className() + "#" + ref.methodName();
    }

    private static String requireProp(Properties props, String key) throws NoSuchMethodException {
        String val = props.getProperty(key);
        if (val == null || val.isEmpty()) {
            throw new NoSuchMethodException("Missing cached property: " + key);
        }
        return val;
    }

    private static Method resolveMethod(ClassLoader loader, String encoded, Class<?> returnType, Class<?>... params)
            throws ReflectiveOperationException {
        if (encoded == null) throw new NoSuchMethodException("Missing method encoding");
        int sep = encoded.indexOf('#');
        if (sep <= 0) throw new NoSuchMethodException("Invalid method encoding: " + encoded);
        Class<?> cls = loader.loadClass(encoded.substring(0, sep));
        Method m = requiredMethod(cls, encoded.substring(sep + 1), returnType, params);
        m.setAccessible(true);
        return m;
    }

    private static Method resolveMethodAnyReturn(ClassLoader loader, String encoded, Class<?>... params)
            throws ReflectiveOperationException {
        if (encoded == null) throw new NoSuchMethodException("Missing method encoding");
        int sep = encoded.indexOf('#');
        if (sep <= 0) throw new NoSuchMethodException("Invalid method encoding: " + encoded);
        Class<?> cls = loader.loadClass(encoded.substring(0, sep));
        Method m = cls.getDeclaredMethod(encoded.substring(sep + 1), params);
        m.setAccessible(true);
        return m;
    }

    private static void addOptionalMethod(List<Method> target, ClassLoader loader, String encoded,
                                          Class<?> returnType, Class<?>... params) {
        if (encoded == null || encoded.isEmpty()) return;
        try {
            target.add(resolveMethod(loader, encoded, returnType, params));
        } catch (ReflectiveOperationException ignored) {
        }
    }

    private static void addOptionalMethodAnyReturn(List<Method> target, ClassLoader loader,
                                                   String encoded, Class<?>... params) {
        if (encoded == null || encoded.isEmpty()) return;
        try {
            target.add(resolveMethodAnyReturn(loader, encoded, params));
        } catch (ReflectiveOperationException ignored) {
        }
    }

    static Method requiredMethod(Class<?> type, String name, Class<?> returnType, Class<?>... parameters)
            throws NoSuchMethodException {
        Method method = type.getDeclaredMethod(name, parameters);
        if (method.getReturnType() != returnType) {
            throw new NoSuchMethodException(method.toString());
        }
        return method;
    }

    @SuppressLint("DiscouragedPrivateApi")
    private static File locateApk(ClassLoader loader, String packageName) {
        // 1. Try reflecting BaseDexClassLoader.pathList.dexElements[].path / dexFile.mFileName
        try {
            Class<?> baseDexCl = Class.forName("dalvik.system.BaseDexClassLoader");
            if (baseDexCl.isInstance(loader)) {
                Field pathListField = baseDexCl.getDeclaredField("pathList");
                pathListField.setAccessible(true);
                Object pathList = pathListField.get(loader);
                if (pathList != null) {
                    Field elementsField = pathList.getClass().getDeclaredField("dexElements");
                    elementsField.setAccessible(true);
                    Object[] elements = (Object[]) elementsField.get(pathList);
                    if (elements != null) {
                        File fallback = null;
                        for (Object element : elements) {
                            File file = extractElementFile(element);
                            if (file != null && file.isFile() && file.getName().endsWith(".apk")
                                    && !file.getAbsolutePath().contains("/overlay/")) {
                                if (file.getAbsolutePath().contains(packageName)) {
                                    return file;
                                }
                                if (fallback == null) fallback = file;
                            }
                        }
                        if (fallback != null) return fallback;
                    }
                }
            }
        } catch (Throwable ignored) {
        }

        // 2. Fallback: parse PathClassLoader.toString() ("zip file \"/path/to/app.apk\"")
        Matcher m = ZIP_PATH_PATTERN.matcher(String.valueOf(loader));
        File fallback = null;
        while (m.find()) {
            File file = new File(m.group(1));
            if (file.isFile()) {
                if (file.getAbsolutePath().contains(packageName)) {
                    return file;
                }
                if (fallback == null) fallback = file;
            }
        }
        return fallback;
    }

    private static File extractElementFile(Object element) {
        if (element == null) return null;
        try {
            Field pathField = element.getClass().getDeclaredField("path");
            pathField.setAccessible(true);
            Object val = pathField.get(element);
            if (val instanceof File f) return f;
        } catch (Throwable ignored) {
        }
        try {
            Field dexFileField = element.getClass().getDeclaredField("dexFile");
            dexFileField.setAccessible(true);
            Object dexFile = dexFileField.get(element);
            if (dexFile != null) {
                Field nameField = dexFile.getClass().getDeclaredField("mFileName");
                nameField.setAccessible(true);
                Object name = nameField.get(dexFile);
                if (name instanceof String s) return new File(s);
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static File cacheFile(String packageName, String scope) {
        int userId = Process.myUid() / 100000;
        return new File("/data/user/" + userId + "/" + packageName + "/cache/hpsf_targets_" + scope + ".properties");
    }

    private static String fingerprint(File apk) {
        return CACHE_SCHEMA + "|" + apk.getAbsolutePath() + "|" + apk.length() + "|" + apk.lastModified();
    }

    private static Properties loadCache(String packageName, String scope, File apk) {
        if (apk == null) return null;
        File file = cacheFile(packageName, scope);
        if (!file.isFile()) return null;
        Properties props = new Properties();
        try (FileInputStream in = new FileInputStream(file)) {
            props.load(in);
            return fingerprint(apk).equals(props.getProperty("fingerprint")) ? props : null;
        } catch (IOException ignored) {
            return null;
        }
    }

    private static void saveCache(String packageName, String scope, File apk, Properties props) {
        if (apk == null) return;
        File file = cacheFile(packageName, scope);
        File dir = file.getParentFile();
        if (dir == null || (!dir.isDirectory() && !dir.mkdirs())) {
            return;
        }
        props.setProperty("fingerprint", fingerprint(apk));
        File tmp = new File(dir, file.getName() + ".tmp." + Process.myPid());
        try (FileOutputStream out = new FileOutputStream(tmp)) {
            props.store(out, null);
        } catch (IOException ignored) {
            //noinspection ResultOfMethodCallIgnored
            tmp.delete();
            return;
        }
        if (!tmp.renameTo(file)) {
            //noinspection ResultOfMethodCallIgnored
            tmp.delete();
        }
    }
}
