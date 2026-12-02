#include <sys/types.h>
#include <cstdlib>
#include <cstring>
#include "zygisk.hpp"

namespace {
class Marker final : public zygisk::ModuleBase {
    zygisk::Api* api;
    JNIEnv* env;

    void onLoad(zygisk::Api* framework, JNIEnv* jni) override {
        api = framework;
        env = jni;
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs*) override {
        api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
    }

    void postAppSpecialize(const zygisk::AppSpecializeArgs* app) override {
        if (!app->nice_name) return;
        const char* name = env->GetStringUTFChars(app->nice_name, nullptr);
        if (!name) return;
        if (std::strcmp(name, "dev.localtest.hpsf.probe") == 0 ||
            std::strcmp(name, "dev.localtest.hpsf.probe.control") == 0) {
            setenv("HPSF_TEST_ZYGISK", "v4", 1);
        }
        env->ReleaseStringUTFChars(app->nice_name, name);
    }

    void preServerSpecialize(zygisk::ServerSpecializeArgs*) override {
        api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
    }
};
}

REGISTER_ZYGISK_MODULE(Marker)
