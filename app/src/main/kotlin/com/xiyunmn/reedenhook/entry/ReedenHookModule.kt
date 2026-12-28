package com.xiyunmn.reedenhook.entry

import android.util.Log
import com.xiyunmn.reedenhook.core.HookApi
import com.xiyunmn.reedenhook.feature.premium.NetworkLicenseOverrideFeature
import com.xiyunmn.reedenhook.host.HostAot
import com.xiyunmn.reedenhook.host.HostPackages
import io.github.libxposed.api.XposedModule
import io.github.libxposed.api.XposedModuleInterface.HotReloadingParam
import io.github.libxposed.api.XposedModuleInterface.ModuleLoadedParam
import io.github.libxposed.api.XposedModuleInterface.PackageLoadedParam
import io.github.libxposed.api.XposedModuleInterface.PackageReadyParam
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Modern libxposed API 102 entry for Reeden (app.reeden).
 */
class ReedenHookModule : XposedModule() {
    private var processName: String = ""
    private val installed = AtomicBoolean(false)

    override fun onModuleLoaded(param: ModuleLoadedParam) {
        HookApi.attach(this)
        processName = param.processName
        log(
            Log.INFO,
            TAG,
            "Module loaded: process=$processName, api=$apiVersion, " +
                "host=${HostPackages.TARGET} baseline=${HostPackages.BASELINE_VERSION_NAME}(${HostPackages.BASELINE_VERSION_CODE})",
        )
    }

    override fun onPackageLoaded(param: PackageLoadedParam) {
        if (!HostPackages.isTargetPackage(param.packageName)) {
            return
        }
        HookApi.i(
            "Target package loaded: package=${param.packageName}, " +
                "process=${HostPackages.processLabel(processName)}, first=${param.isFirstPackage}",
        )
    }

    override fun onPackageReady(param: PackageReadyParam) {
        if (!HostPackages.isTargetPackage(param.packageName)) {
            return
        }
        if (!param.isFirstPackage) {
            HookApi.w("Skip secondary package callback: ${param.packageName}")
            return
        }
        if (!HostPackages.isMainProcess(processName)) {
            HookApi.i("Skip non-main process: $processName")
            return
        }
        if (!installed.compareAndSet(false, true)) {
            HookApi.w("Features already installed in this process")
            return
        }

        val appInfo = param.applicationInfo
        val apkPaths = buildList {
            appInfo.sourceDir?.let(::add)
            appInfo.splitSourceDirs?.forEach(::add)
        }
        HookApi.i(
            "Target ready: package=${param.packageName}, process=$processName, " +
                "classLoader=${param.classLoader}, dartBaseline=${HostAot.DART_VERSION}",
        )
        NetworkLicenseOverrideFeature.install(this, param.classLoader, apkPaths, processName)
    }

    override fun onHotReloading(param: HotReloadingParam): Boolean {
        HookApi.i(
            "Hot reload rejected (restart host process to apply module updates): " +
                "process=${HostPackages.processLabel(processName)}",
        )
        return false
    }

    private companion object {
        const val TAG = "ReedenHook.Module"
    }
}
