package io.github.joyelliot.hyperpasskeysyncfix;

import java.lang.reflect.Method;

public interface HookRuntime {
    interface Chain {
        Object getThisObject();
        Object getArg(int index);
        Object proceed() throws Throwable;
    }

    interface Hooker {
        Object intercept(Chain chain) throws Throwable;
    }

    interface Handle {
        void unhook();
    }

    Handle hook(Method method, Hooker hooker);
    void deoptimize(Method method);
    void log(int priority, String tag, String message);
    String backendName();
}
