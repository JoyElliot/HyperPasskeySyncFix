# HyperPasskey Sync Fix

本项目主要针对旧款小米和 REDMI 机型移植新版 HyperOS 后的兼容问题。移植包带来的新版云服务如果无法调用设备保留的旧 KeyBag HAL／TEE 接口，开启「同步此设备」时可能提示「服务器繁忙」，导致小米原生通行密钥无法正常云同步。

项目提供**功能完全等价的两个版本（二选一安装即可）**：
- **LSPosed 版（APK）**：基于 LSPosed API 102，适合已安装 LSPosed 的环境。
- **Zygisk 独立版（ZIP）**：基于 Zygisk API v4 与 LSPlant，无需安装 LSPosed，仅在三个目标系统进程中加载。

两个版本共享同一套核心同步引擎（`:core`）和本地同步状态，通过小米旧版云空间恢复原生通行密钥的自动双向同步，普通密码继续走原厂同步流程；可在两版之间无缝切换。若不慎同时启用两版，模块内置进程级互斥保护，后初始化的一方会自动跳过，避免重复 Hook。

An LSPosed / standalone Zygisk fix for Xiaomi's native passkey cloud sync on older devices ported to newer HyperOS builds that still use a legacy KeyBag HAL and trusted application. Tested on Redmi Note 12 Turbo (`marble`).

## 当前兼容范围

| 机型 | 固件 | 验证范围 |
| --- | --- | --- |
| Redmi Note 12 Turbo（`marble`） | `OS4.0.6.0.XPCCNXM` 江南移植包 | 实机验证 LSPosed 版与 Zygisk 独立版三进程挂载、无变更同步、自动上传、恢复、恢复后网页验签、双向软删除，以及从「最近删除」恢复 |

模块**不锁定具体机型或目标 APK 版本**：启动时按目标系统应用中的稳定协议/日志特征动态解析所需 Hook 点，并按 APK 指纹将结果缓存在应用缓存目录（首次解析仅耗时数十毫秒，后续启动直接命中缓存）；若接口发生不兼容变动，该进程的 Hook 会自动回滚停用。只要旧款小米／REDMI 移植机遇到相同的旧 KeyBag HAL 故障且旧版 MasterKey 已导入 TEE，均可直接使用。

旧版 Xiaomi MasterKey 必须已经恢复到系统并写入 TEE。同步前，模块会确认系统安装版本、TEE 版本和旧云空间版本三者相同（空闲周期同步在 10 分钟内复用进程内校验结果，任何本地上传或云端写入前均会重新做完整三方校验）。旧密钥的初次恢复和 TEE 导入需要原厂流程处理。云端删除使用旧服务的软删除语义。

本地扫描只读取待处理的记录。若创建请求已到达云端、设备却没收到确认，模块会在下次同步时核对创建时的显示信息，再决定保留哪一端的改名。两端都有不同修改且无法判断先后时，会保留两端的数据，并在同步日志的 `conflicts` 中计数。

## 使用（二选一）

### 方式一：LSPosed 版（APK）

1. 从 [LSPosed 模块仓库](https://github.com/Xposed-Modules-Repo/io.github.joyelliot.hyperpasskeysyncfix) 或 [GitHub Releases](https://github.com/JoyElliot/HyperPasskeySyncFix/releases) 下载并安装 `HyperPasskeySyncFix-v<版本号>.apk`（从 `0.19.0` 及更早版本升级时，由于包名已变更为 `io.github.joyelliot.hyperpasskeysyncfix`，请先卸载旧版 `dev.localtest.xiaomicloudsync` 再安装并重新启用作用域）。
2. 在支持 API 102 的 LSPosed 中启用模块，选择 `com.miui.cloudservice` 和 `com.miui.passwords` 作为作用域；后续可通过 LSPosed Manager 内置仓库直接检查更新。
3. 重启这两个作用域应用，打开系统密码管理中的「同步此设备」。本机变更会请求系统同步，云端变更由系统后台任务拉取。

### 方式二：Zygisk 独立版（ZIP）

1. 确认设备已启用 Zygisk（Zygisk Next / ReZygisk / Magisk 内置 Zygisk）；若此前启用了 LSPosed 版，请先在 LSPosed 中停用。
2. 从 [Releases](https://github.com/JoyElliot/HyperPasskeySyncFix/releases) 下载 `HyperPasskeySyncFix-Zygisk-v<版本号>.zip`，在 KernelSU / FinaSU / Magisk / APatch 中刷入并重启设备；模块内置 `updateJson`，后续正式版可在 Root 管理器中直接在线检测并更新。
3. 重启后打开系统密码管理中的「同步此设备」即可使用。模块在除 `com.miui.cloudservice`、`com.miui.passwords` 与 `com.miui.passwords:sync` 之外的所有进程中会立即自行卸载（`DLCLOSE_MODULE_LIBRARY`）。

模块调用原厂签名的 FIDO 服务封装和导入凭据，并复用小米原厂账号认证发出云请求。系统 APK、HAL 和 TEE 固件继续由设备上的原厂签名组件提供。

## 构建

克隆仓库时拉取递归子模块（构建 Zygisk 独立版需要 `third_party/LSPlant` 及其子模块）：

```sh
git clone --recursive https://github.com/JoyElliot/HyperPasskeySyncFix.git
```

推送到 `main` 或向 `main` 提交 PR 时，GitHub Actions 会运行 lint 并同时构建 debug 版 LSPosed APK 与 Zygisk ZIP。打开 [Android Build & Release 工作流](https://github.com/JoyElliot/HyperPasskeySyncFix/actions/workflows/android.yml)，可在对应运行的 Artifacts 中下载 `apk-debug` 和 `zygisk-debug`。

准备环境：
- **通用**：JDK 17 或更高版本、Android SDK Platform 37.0、Build Tools 36.0.0。模块以 Android 17（API 37）为目标，最低安装版本为 Android 14（API 34）。
- **构建 Zygisk 独立版额外需要**：Android NDK `30.0.16248370` 与 CMake `3.31.6`。

```sh
# 仅构建 LSPosed APK（纯 Java，无需 NDK）
./gradlew :app:assembleDebug

# 构建 Zygisk 独立版 ZIP（arm64-v8a + armeabi-v7a）
./gradlew :zygisk:assembleZygiskRelease
```

在 Windows 上用 `gradlew.bat`。LSPosed APK 产物位于 `app/build/outputs/apk/debug/app-debug.apk`（使用本机调试签名，覆盖发布版需匹配原签名）；Zygisk ZIP 产物位于 `zygisk/build/outputs/zygisk/release/`。

## 许可协议

本项目源码使用 [Apache License 2.0](LICENSE)。
- LSPosed 版 APK 仅在编译期依赖框架提供的 [libxposed API 102](https://github.com/libxposed/api)（Apache License 2.0）。
- Zygisk 独立版模块二进制静态链接了 [LSPlant](https://github.com/LSPosed/LSPlant) 与 DexBuilder（LGPL-3.0）、Dobby（Apache License 2.0）、[xDL](https://github.com/hexhacking/xDL)（MIT）等开源组件，完整声明见 [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt)。

## 发布

更新 [gradle.properties](gradle.properties) 中的 `MODULE_VERSION_CODE` 和 `MODULE_VERSION_NAME`（LSPosed APK 与 Zygisk `module.prop` 共用此版本），将改动合入 `main`，然后推送与 `MODULE_VERSION_NAME` 一致的 `v<版本号>` 标签。使用带注释的标签时，标签说明会成为发布说明。

GitHub Actions 会从该标签同时构建 release 版 LSPosed APK 与 Zygisk ZIP，核对两者的身份与版本，用 `release` 环境中的原发布密钥为 APK 签名并校验证书指纹，然后将两个产物一起发布到 [GitHub Releases](https://github.com/JoyElliot/HyperPasskeySyncFix/releases)。正式版（非 Pre-release）还会自动更新 `update` 分支上的 `update.json` 与 `changelog.md` 供 Zygisk 管理器在线更新；若在 `release` 环境中配置了具有 `public_repo` 权限的 `LSPOSED_REPO_TOKEN`，CI 也会同步将已签名 APK 发布到 [LSPosed 模块仓库](https://github.com/Xposed-Modules-Repo/io.github.joyelliot.hyperpasskeysyncfix)。构建或上传失败时，可以在 Actions 中重新运行该标签的任务。
