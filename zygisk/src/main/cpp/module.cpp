#include <android/log.h>
#include <dobby.h>
#include <jni.h>
#include <sys/mman.h>
#include <sys/system_properties.h>
#include <unistd.h>

#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <string_view>

#include "payload_dex.h"
#include "xdl_wrap.h"
#include "zygisk.hpp"

import lsplant;

namespace {

constexpr const char *kLogTag = "XiaomiCloudSyncTest";
constexpr const char *kCloudPackage = "com.miui.cloudservice";
constexpr const char *kPasswordsPackage = "com.miui.passwords";
constexpr const char *kPasswordsSyncProcess = "com.miui.passwords:sync";
constexpr const char *kBootstrapClass = "dev.localtest.xiaomicloudsync.zygisk.ZygiskBootstrap";

#define ALOGI(...) __android_log_print(ANDROID_LOG_INFO, kLogTag, __VA_ARGS__)
#define ALOGW(...) __android_log_print(ANDROID_LOG_WARN, kLogTag, __VA_ARGS__)

jobject g_payload_loader = nullptr;

bool IsTargetDevice() {
    char device[PROP_VALUE_MAX] = {};
    __system_property_get("ro.product.device", device);
    return std::strcmp(device, "marble") == 0;
}

const char *TargetPackageForProcess(const char *process_name) {
    if (!process_name) return nullptr;
    if (std::strcmp(process_name, kCloudPackage) == 0) {
        return kCloudPackage;
    }
    if (std::strcmp(process_name, kPasswordsPackage) == 0 ||
        std::strcmp(process_name, kPasswordsSyncProcess) == 0) {
        return kPasswordsPackage;
    }
    return nullptr;
}

void *InlineHooker(void *target, void *hooker) {
    const auto page_size = static_cast<uintptr_t>(sysconf(_SC_PAGESIZE));
    const auto addr = reinterpret_cast<uintptr_t>(target);
    const auto start = addr & ~(page_size - 1);
    const auto end = (addr + page_size + page_size - 1) & ~(page_size - 1);
    ::mprotect(reinterpret_cast<void *>(start), end - start, PROT_READ | PROT_WRITE | PROT_EXEC);
    void *origin = nullptr;
    if (DobbyHook(target, hooker, &origin) == RS_SUCCESS) {
        return origin;
    }
    return nullptr;
}

bool InlineUnhooker(void *func) {
    return DobbyDestroy(func) == RT_SUCCESS;
}

bool CheckAndClearException(JNIEnv *env, const char *step) {
    if (!env->ExceptionCheck()) {
        return false;
    }
    env->ExceptionClear();
    ALOGW("Zygisk step failed with Java exception: %s", step);
    return true;
}

jobject JNICALL NativeHook(JNIEnv *env, jclass, jobject target, jobject hooker, jobject callback) {
    return lsplant::Hook(env, target, hooker, callback);
}

jboolean JNICALL NativeUnhook(JNIEnv *env, jclass, jobject target) {
    return lsplant::UnHook(env, target) ? JNI_TRUE : JNI_FALSE;
}

jboolean JNICALL NativeDeoptimize(JNIEnv *env, jclass, jobject method) {
    return lsplant::Deoptimize(env, method) ? JNI_TRUE : JNI_FALSE;
}

bool TrustPayloadClassLoader(JNIEnv *env, jobject dex_loader) {
    jclass base_dex_cl = env->FindClass("dalvik/system/BaseDexClassLoader");
    jclass dex_path_list_cls = env->FindClass("dalvik/system/DexPathList");
    jclass element_cls = env->FindClass("dalvik/system/DexPathList$Element");
    jclass dex_file_cls = env->FindClass("dalvik/system/DexFile");
    if (CheckAndClearException(env, "find dex classes") ||
        !base_dex_cl || !dex_path_list_cls || !element_cls || !dex_file_cls) {
        return false;
    }

    jfieldID path_list_f = env->GetFieldID(base_dex_cl, "pathList", "Ldalvik/system/DexPathList;");
    jfieldID elements_f = env->GetFieldID(dex_path_list_cls, "dexElements", "[Ldalvik/system/DexPathList$Element;");
    jfieldID dex_file_f = env->GetFieldID(element_cls, "dexFile", "Ldalvik/system/DexFile;");
    jfieldID cookie_f = env->GetFieldID(dex_file_cls, "mCookie", "Ljava/lang/Object;");
    if (CheckAndClearException(env, "resolve dex fields") ||
        !path_list_f || !elements_f || !dex_file_f || !cookie_f) {
        return false;
    }

    jobject path_list = env->GetObjectField(dex_loader, path_list_f);
    if (!path_list) return false;
    auto elements = static_cast<jobjectArray>(env->GetObjectField(path_list, elements_f));
    if (!elements) return false;

    const jsize count = env->GetArrayLength(elements);
    bool trusted_any = false;
    for (jsize i = 0; i < count; ++i) {
        jobject elem = env->GetObjectArrayElement(elements, i);
        if (!elem) continue;
        jobject dex_file = env->GetObjectField(elem, dex_file_f);
        if (dex_file) {
            jobject cookie = env->GetObjectField(dex_file, cookie_f);
            if (cookie) {
                if (lsplant::MakeDexFileTrusted(env, cookie)) {
                    trusted_any = true;
                }
                env->DeleteLocalRef(cookie);
            }
            env->DeleteLocalRef(dex_file);
        }
        env->DeleteLocalRef(elem);
    }
    return trusted_any && !CheckAndClearException(env, "MakeDexFileTrusted");
}

void InstallInTargetProcess(JNIEnv *env, const char *target_package, const char *process_name) {
    std::unique_ptr<void, decltype(&xdl_close)> art{xdl_open("libart.so", XDL_DEFAULT), xdl_close};
    if (!art) {
        ALOGW("Zygisk failed to open libart.so in %s", process_name);
        return;
    }

    lsplant::InitInfo init_info{
        .inline_hooker = InlineHooker,
        .inline_unhooker = InlineUnhooker,
        .art_symbol_resolver =
            [&art](std::string_view symbol) -> void * {
                void *addr = xdl_sym(art.get(), symbol.data(), nullptr);
                return addr ? addr : xdl_dsym(art.get(), symbol.data(), nullptr);
            },
        .art_symbol_prefix_resolver =
            [&art](std::string_view symbol) -> void * {
                void *addr = xdl_sym(art.get(), symbol.data(), nullptr);
                return addr ? addr : xdl_dsym_prefix(art.get(), symbol.data(), nullptr);
            },
        .generated_class_name = "HpsfHooker_",
        .generated_source_name = "Hpsf",
    };

    if (!lsplant::Init(env, init_info)) {
        ALOGW("LSPlant init failed in %s", process_name);
        return;
    }

    if (env->PushLocalFrame(64) != JNI_OK) {
        ALOGW("Unable to push JNI local frame in %s", process_name);
        return;
    }

    jobject dex_buffer = env->NewDirectByteBuffer(
        const_cast<std::uint8_t *>(kPayloadDex), static_cast<jlong>(kPayloadDexSize));
    jclass in_memory_cl = env->FindClass("dalvik/system/InMemoryDexClassLoader");
    jmethodID cl_init = in_memory_cl
        ? env->GetMethodID(in_memory_cl, "<init>", "(Ljava/nio/ByteBuffer;Ljava/lang/ClassLoader;)V")
        : nullptr;
    if (CheckAndClearException(env, "prepare InMemoryDexClassLoader") || !dex_buffer || !cl_init) {
        env->PopLocalFrame(nullptr);
        return;
    }

    jobject dex_loader = env->NewObject(in_memory_cl, cl_init, dex_buffer, nullptr);
    if (CheckAndClearException(env, "create InMemoryDexClassLoader") || !dex_loader) {
        env->PopLocalFrame(nullptr);
        return;
    }

    if (!TrustPayloadClassLoader(env, dex_loader)) {
        ALOGW("Failed to mark payload DEX trusted in %s", process_name);
        env->PopLocalFrame(nullptr);
        return;
    }

    g_payload_loader = env->NewGlobalRef(dex_loader);

    jclass class_loader_cls = env->FindClass("java/lang/ClassLoader");
    jmethodID load_class = class_loader_cls
        ? env->GetMethodID(class_loader_cls, "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;")
        : nullptr;
    jstring class_name = env->NewStringUTF(kBootstrapClass);
    auto bootstrap_cls = (load_class && class_name)
        ? static_cast<jclass>(env->CallObjectMethod(dex_loader, load_class, class_name))
        : nullptr;
    if (CheckAndClearException(env, "load ZygiskBootstrap") || !bootstrap_cls) {
        env->PopLocalFrame(nullptr);
        return;
    }

    static const JNINativeMethod kNativeMethods[] = {
        {"nativeHook",
         "(Ljava/lang/reflect/Method;Ljava/lang/Object;Ljava/lang/reflect/Method;)Ljava/lang/reflect/Method;",
         reinterpret_cast<void *>(NativeHook)},
        {"nativeUnhook", "(Ljava/lang/reflect/Method;)Z", reinterpret_cast<void *>(NativeUnhook)},
        {"nativeDeoptimize", "(Ljava/lang/reflect/Method;)Z", reinterpret_cast<void *>(NativeDeoptimize)},
    };
    if (env->RegisterNatives(bootstrap_cls, kNativeMethods,
                             static_cast<jint>(sizeof(kNativeMethods) / sizeof(kNativeMethods[0]))) != JNI_OK ||
        CheckAndClearException(env, "RegisterNatives")) {
        ALOGW("RegisterNatives failed in %s", process_name);
        env->PopLocalFrame(nullptr);
        return;
    }

    jmethodID bootstrap_method =
        env->GetStaticMethodID(bootstrap_cls, "bootstrap", "(Ljava/lang/String;)V");
    jstring pkg_str = env->NewStringUTF(target_package);
    if (CheckAndClearException(env, "resolve bootstrap method") || !bootstrap_method || !pkg_str) {
        env->PopLocalFrame(nullptr);
        return;
    }

    env->CallStaticVoidMethod(bootstrap_cls, bootstrap_method, pkg_str);
    if (!CheckAndClearException(env, "ZygiskBootstrap.bootstrap")) {
        ALOGI("Zygisk bootstrap armed in %s", process_name);
    }
    env->PopLocalFrame(nullptr);
}

class HyperPasskeyZygiskModule final : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api *api, JNIEnv *env) override {
        api_ = api;
        env_ = env;
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs *args) override {
        if (!IsTargetDevice() || !args || !args->nice_name) {
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }
        const char *name = env_->GetStringUTFChars(args->nice_name, nullptr);
        if (!name) {
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }
        const char *pkg = TargetPackageForProcess(name);
        if (pkg != nullptr) {
            target_package_ = pkg;
            process_name_ = name;
            should_inject_ = true;
        } else {
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
        }
        env_->ReleaseStringUTFChars(args->nice_name, name);
    }

    void postAppSpecialize(const zygisk::AppSpecializeArgs *) override {
        if (!should_inject_ || target_package_ == nullptr) {
            return;
        }
        InstallInTargetProcess(env_, target_package_, process_name_.c_str());
    }

    void preServerSpecialize(zygisk::ServerSpecializeArgs *) override {
        api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
    }

private:
    zygisk::Api *api_ = nullptr;
    JNIEnv *env_ = nullptr;
    const char *target_package_ = nullptr;
    std::string process_name_;
    bool should_inject_ = false;
};

}  // namespace

REGISTER_ZYGISK_MODULE(HyperPasskeyZygiskModule)
