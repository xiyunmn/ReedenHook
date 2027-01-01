# ReedenHook

ReedenHook 是面向 Android 端 Reeden（`app.reeden`）的 LSPosed 模块，基于 libxposed API 102 开发。
## 版本与兼容范围

- **当前模块版本**：`0.7.3`（`versionCode 19`，包名 `com.xiyunmn.reedenhook`）
- **兼容起点**：**Reeden `2.1.1-beta`（build `810`）**，已验证 **Reeden `2.1.1`（build `821`、`826`）**，仅支持 `arm64-v8a`

## 环境要求

- Android 8.0 及以上（`minSdk 26`），`arm64-v8a` 设备
- 支持 libxposed API 102 的 LSPosed 框架
- Reeden `2.1.1-beta`（`810`）或更高版本

## 安装与使用

1. 安装 `ReedenHook` APK，并在 LSPosed 管理器中启用模块。
2. 作用域仅勾选 Reeden（`app.reeden`）。
3. 强制停止 Reeden 后重新打开。
4. 进入应用检查是否正常。

## 工作机制

- 仅拦截 Reeden 的许可证校验请求，不影响阅读同步、下载等正常联网功能。
- 在宿主尚未打开本地 Hive 配置库的安全窗口内，仅以只追加方式补齐离线状态记录；宿主打开该配置库后立即停止检查与写入，不截断、不覆盖、不改动其它阅读配置，也不向宿主目录写入临时文件或日志文件。
- 模块更新后不支持热重载，需重启 Reeden 进程生效。
- 采用动态识别与快照基线特征校验方式适配宿主结构；若后续版本变动导致无法匹配，模块会自动跳过对应修改，避免造成闪退。

## 日志排查

若安装后未生效，可先按以下步骤检查：

1. 确认已在 LSPosed 管理器中启用模块，且作用域已勾选 Reeden（`app.reeden`）。
2. 强制停止 Reeden 后重新打开，确保生效。
3. 确认设备为 `arm64-v8a` 架构，且 Reeden 版本不低于 `2.1.1-beta`（`810`）。

如需进一步排查，可在 LSPosed 管理器的日志页面查看模块日志，或通过 ADB 导出：

```powershell
adb logcat -d -s ReedenHook ReedenHook.Module ReedenHook.Network ReedenHook.Integrity ReedenHook.Native
```

- **没有模块相关日志**：模块尚未注入，请重新检查 LSPosed 启用状态、作用域勾选，并再次强制停止后重新打开 Reeden。
- **日志提示匹配失败或异常**：通常说明新版本 Reeden 调整了内部结构，模块已自动跳过修改。

## 从源码构建

构建需要 JDK 25、Android SDK 与 NDK（项目配置见 [app/build.gradle.kts](app/build.gradle.kts)）。在 PowerShell 7 下执行：

```powershell
.\gradlew.bat verifyArchitecture :app:assembleDebug
adb install -r app\build\outputs\apk\debug\app-debug.apk
```

`:verifyArchitecture` 会在构建前自动校验 libxposed API 102 元数据、单宿主作用域与入口声明。

## 免责声明

本项目仅供本地学习、逆向研究与授权测试使用。修改第三方应用运行时行为可能导致宿主异常、功能失效或本地数据损坏，请提前备份个人数据并自行承担使用风险。
