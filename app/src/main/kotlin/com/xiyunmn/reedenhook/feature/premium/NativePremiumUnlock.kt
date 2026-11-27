package com.xiyunmn.reedenhook.feature.premium

import com.xiyunmn.reedenhook.core.HookApi

/**
 * JNI bridge for the Reeden >= 2.1.1-beta license-status bypass in `libreeden_unlock.so`.
 */
object NativePremiumUnlock {
    @Volatile
    private var libraryLoaded: Boolean = false

    @Volatile
    private var loadError: String? = null

    fun ensureLoaded(): Boolean {
        if (libraryLoaded) {
            return true
        }
        synchronized(this) {
            if (libraryLoaded) {
                return true
            }
            return runCatching {
                System.loadLibrary("reeden_unlock")
                libraryLoaded = true
                loadError = null
                HookApi.i("NativePremiumUnlock library loaded")
                true
            }.getOrElse { throwable ->
                loadError = throwable.message ?: throwable.javaClass.name
                HookApi.e("NativePremiumUnlock load failed: $loadError", throwable = throwable)
                false
            }
        }
    }

    fun installLicenseStatusBypass(): Int {
        if (!ensureLoaded()) {
            return -100
        }
        return runCatching { nativeInstallLicenseStatusBypass() }
            .getOrElse { throwable ->
                HookApi.e("nativeInstallLicenseStatusBypass failed", throwable = throwable)
                -101
            }
    }

    fun isLicenseStatusBypassInstalled(): Boolean {
        if (!libraryLoaded) {
            return false
        }
        return runCatching { nativeIsLicenseStatusBypassInstalled() }.getOrDefault(false)
    }

    fun uninstall() {
        if (!libraryLoaded) {
            return
        }
        runCatching { nativeUninstall() }
            .onFailure { HookApi.e("nativeUninstall failed", throwable = it) }
    }

    fun status(): String {
        if (!libraryLoaded) {
            return "library not loaded: ${loadError ?: "n/a"}"
        }
        return runCatching { nativeStatus() }.getOrDefault("status unavailable")
    }

    private external fun nativeInstallLicenseStatusBypass(): Int
    private external fun nativeIsLicenseStatusBypassInstalled(): Boolean
    private external fun nativeUninstall()
    private external fun nativeStatus(): String
}
