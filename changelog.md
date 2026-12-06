- 新增零依赖 Dalvik DEX 扫描器与动态目标解析（`DexScanner` / `TargetResolver`），不再硬编码目标系统应用的混淆类名与方法名，按 APK 指纹缓存解析结果（热启动约 2–4 ms）；遇不兼容变更时自动安全回滚停用。
- 移除机型硬限制，凡遇到相同旧 KeyBag HAL 故障且旧版 MasterKey 已导入 TEE 的小米／REDMI 移植机均可直接使用。

- 优化通行密钥同步轮次、空闲期三方版本校验缓存（10 分钟复用，任何上传或云端写入前强制重做完整校验）、IPC 判定与启动调度。
- 精简 Zygisk 原生进程匹配与引导热路径，延迟主线程 Handler 初始化。

- **LSPosed 版包名变更为 `io.github.joyelliot.hyperpasskeysyncfix`**，已上架 [LSPosed 官方模块仓库](https://github.com/Xposed-Modules-Repo/io.github.joyelliot.hyperpasskeysyncfix) 支持管理器内直接更新（内置新旧包名跨版本互斥保护）。
  > 从 `v0.19.0` 及更早版本（`dev.localtest.xiaomicloudsync`）升级 LSPosed 版时，请先卸载旧包再安装本版本并重新勾选作用域。
- **Zygisk 独立版**内置 `updateJson`，支持在 KernelSU / FinaSU / Magisk / APatch 模块列表中直接检测并一键更新正式版。
- 为 LSPosed 版新增纯矢量自适应应用图标，支持 HyperOS 方圆／圆形裁切与 Android 14–17 单色主题图标。

- `HyperPasskeySyncFix-v0.20.0.apk`：LSPosed 模块版（支持 API 102，正式证书签名）
- `HyperPasskeySyncFix-Zygisk-v0.20.0.zip`：Zygisk 独立模块版（含 `arm64-v8a` / `armeabi-v7a`）


