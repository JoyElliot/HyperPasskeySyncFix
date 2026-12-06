package io.github.joyelliot.hyperpasskeysyncfix;

import io.github.libxposed.api.XposedModule;

import java.lang.reflect.Method;

public final class CloudSyncModule extends XposedModule {
    private final PasskeySyncInstaller installer = new PasskeySyncInstaller(new LspRuntime());

    @Override
    public void onPackageReady(PackageReadyParam param) {
        installer.onPackageReady(param.isFirstPackage(), param.getPackageName(), param.getClassLoader());
    }

    private final class LspRuntime implements HookRuntime {
        @Override
        public Handle hook(Method method, Hooker hooker) {
            HookHandle handle = CloudSyncModule.this.hook(method).intercept(chain ->
                    hooker.intercept(new Chain() {
                        @Override
                        public Object getThisObject() {
                            return chain.getThisObject();
                        }

                        @Override
                        public Object getArg(int index) {
                            return chain.getArg(index);
                        }

                        @Override
                        public Object proceed() throws Throwable {
                            return chain.proceed();
                        }
                    }));
            return handle::unhook;
        }

        @Override
        public void deoptimize(Method method) {
            CloudSyncModule.this.deoptimize(method);
        }

        @Override
        public void log(int priority, String tag, String message) {
            CloudSyncModule.this.log(priority, tag, message);
        }

        @Override
        public String backendName() {
            return "lsposed";
        }
    }
}
