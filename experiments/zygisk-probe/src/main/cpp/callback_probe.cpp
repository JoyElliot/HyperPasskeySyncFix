#include <jni.h>
#include <jvmti.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {
jvmtiEnv* tooling = nullptr;
jmethodID target = nullptr;
jlocation entry = 0;
int hits = 0;
jvmtiError overrideError = JVMTI_ERROR_NONE;

void fail(JNIEnv* env, const char* operation, jint error) {
    if (tooling) {
        tooling->DisposeEnvironment();
        tooling = nullptr;
    }
    char message[150];
    std::snprintf(message, sizeof(message), "%s failed (%d)", operation, error);
    env->ThrowNew(env->FindClass("java/lang/IllegalStateException"), message);
}

void JNICALL onBreakpoint(jvmtiEnv* ti, JNIEnv*, jthread thread, jmethodID method, jlocation) {
    if (method == target && ++hits == 2) {
        overrideError = ti->ForceEarlyReturnInt(thread, 73);
    }
}
}

extern "C" JNIEXPORT jint JNICALL Agent_OnAttach(JavaVM* vm, char*, void*) {
    return vm->GetEnv(reinterpret_cast<void**>(&tooling), JVMTI_VERSION_1_2);
}

extern "C" JNIEXPORT jboolean JNICALL
Java_dev_localtest_hpsf_probe_Probe_observedZygisk(JNIEnv*, jclass) {
    const char* value = std::getenv("HPSF_TEST_ZYGISK");
    return value && std::strcmp(value, "v4") == 0;
}

extern "C" JNIEXPORT void JNICALL
Java_dev_localtest_hpsf_probe_Probe_arm(JNIEnv* env, jclass probe) {
    if (!tooling) {
        fail(env, "Agent_OnAttach", JNI_ERR);
        return;
    }
    target = env->GetStaticMethodID(probe, "sample", "(I)I");
    if (!target) {
        tooling->DisposeEnvironment();
        tooling = nullptr;
        return;
    }

    jvmtiCapabilities capabilities{};
    capabilities.can_generate_breakpoint_events = 1;
    capabilities.can_force_early_return = 1;
    jvmtiEventCallbacks callbacks{};
    callbacks.Breakpoint = onBreakpoint;
    jlocation end;
    jthread thread = nullptr;
    jvmtiError error = tooling->AddCapabilities(&capabilities);
    if (error != JVMTI_ERROR_NONE) { fail(env, "AddCapabilities", error); return; }
    error = tooling->SetEventCallbacks(&callbacks, sizeof(callbacks));
    if (error != JVMTI_ERROR_NONE) { fail(env, "SetEventCallbacks", error); return; }
    error = tooling->GetMethodLocation(target, &entry, &end);
    if (error != JVMTI_ERROR_NONE) { fail(env, "GetMethodLocation", error); return; }
    error = tooling->GetCurrentThread(&thread);
    if (error != JVMTI_ERROR_NONE) { fail(env, "GetCurrentThread", error); return; }
    error = tooling->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_BREAKPOINT, thread);
    if (error != JVMTI_ERROR_NONE) { fail(env, "SetEventNotificationMode", error); return; }
    hits = 0;
    overrideError = JVMTI_ERROR_NONE;
    error = tooling->SetBreakpoint(target, entry);
    if (error != JVMTI_ERROR_NONE) fail(env, "SetBreakpoint", error);
}

extern "C" JNIEXPORT jint JNICALL
Java_dev_localtest_hpsf_probe_Probe_disarm(JNIEnv* env, jclass) {
    jvmtiError cleared = tooling->ClearBreakpoint(target, entry);
    jvmtiError disposed = tooling->DisposeEnvironment();
    tooling = nullptr;
    if (cleared != JVMTI_ERROR_NONE) fail(env, "ClearBreakpoint", cleared);
    else if (disposed != JVMTI_ERROR_NONE) fail(env, "DisposeEnvironment", disposed);
    else if (overrideError != JVMTI_ERROR_NONE) fail(env, "ForceEarlyReturnInt", overrideError);
    return hits;
}
