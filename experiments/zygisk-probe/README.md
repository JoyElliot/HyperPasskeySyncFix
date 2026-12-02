# Zygisk 加载和 Java 方法回调实验

这个独立工程验证两件事。模块 ZIP 在两个指定测试进程中设置标记，测试进程据此报告 Zygisk 是否加载了模块。随后测试 APK 通过 Android 的 `Debug.attachJvmtiAgent` 请求附加自己的 JVMTI agent，在本应用的 Java 方法 `sample(41)` 上验证断点和提前返回。

## 实机结果

2026-12-02 在 Redmi Note 12 Turbo（`marble`，Android 17 / API 37）上使用 KernelSU 和已安装的 Zygisk Next 1.5.3（880）运行。正式版的 LSPosed 模块由用户停用。

| 条件 | 进程 | 加载标记 | 调试 APK | 非调试对照 APK |
| --- | --- | --- | --- | --- |
| 安装实验 ZIP 前 | 默认 ABI | `absent` | 方法返回 42、73、42 | 系统拒绝附加 agent |
| 安装 ZIP 并重启后 | 32 位 ARM | `zygisk` | 方法返回 42、73、42 | 系统拒绝附加 agent |
| 安装 ZIP 并重启后 | 64 位 ARM | `zygisk` | 方法返回 42、73、42 | 系统拒绝附加 agent |

第一次命中断点后执行原方法。第二次命中时直接返回 73。移除断点后再调用，恢复返回 42。三次调用后的方法体执行次数依次为 1、1、2，断点总共命中两次。

两种进程位数的非调试包均观察到加载标记，随后收到 `SecurityException: Can't attach agent, process is not debuggable.`。Zygisk 加载成功与 Android 允许调试附加是两个独立条件。此次设备上的小米密码管理 1.1.25 和云服务 1.12.0.10.25 均未声明 `DEBUGGABLE`；当前实验不能作为这两个宿主的 Java Hook 后端。实验不调用通行密钥同步服务。

## 复测

使用 Android SDK 37、NDK 26.1.10909125、CMake 3.22.1，以及带 JVMTI 头文件的 JDK（实测 JDK 21）。在仓库根目录运行：

```sh
./gradlew -p experiments/zygisk-probe probeZip assembleRelease lintDebug
```

Windows 使用 `gradlew.bat`。产物位于实验工程自己的 `build/outputs`。其中 `zygisk/hpsf-zygisk-probe.zip` 仅包含模块说明和两种 ABI 的标记库；`apk/debug` 与 `apk/release` 分别是可调试测试包和使用本机调试证书签名的非调试对照包。两个 APK 都只用作实验宿主。

安装两个 APK 后，通过以下命令运行自测。安装实验 ZIP 之前传 `-e loader absent`；用现有 root 模块管理器安装 ZIP 并重启后传 `-e loader zygisk`。

```sh
adb shell am instrument -w -r -e loader zygisk dev.localtest.hpsf.probe/.Probe
adb shell am instrument -w -r -e loader zygisk dev.localtest.hpsf.probe.control/dev.localtest.hpsf.probe.Probe
```

分别复测进程位数时，给 `adb install -r -t` 和 `am instrument` 均指定 `--abi armeabi-v7a` 或 `--abi arm64-v8a`，核对输出中的 `processBits`。验收时同时检查 `outcome=PASS`、预期的 `loader` 与 `INSTRUMENTATION_CODE: -1`。非调试包的通过条件是 Android 返回附加拒绝。

实验使用官方 Zygisk API v4 头文件，版本固定在 [7bb941a](https://github.com/topjohnwu/zygisk-module-sample/blob/7bb941ac8edfcffd1d23761e401c45ca95409dc1/module/jni/zygisk.hpp)。Java 方法回调使用 [Android ART TI](https://source.android.com/docs/core/runtime/art-ti)。
