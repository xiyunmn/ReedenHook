package com.xiyunmn.reedenhook.host

/**
 * Host package metadata for Reeden (app.reeden).
 * Keep TARGET in sync with META-INF/xposed/scope.list.
 */
object HostPackages {
    const val TARGET: String = "app.reeden"
    const val BASELINE_VERSION_NAME: String = "2.1.1-beta"
    const val BASELINE_VERSION_CODE: Int = 810

    fun isTargetPackage(packageName: String): Boolean = packageName == TARGET

    fun isMainProcess(processName: String?): Boolean {
        return processName.isNullOrEmpty() || processName == TARGET
    }

    fun processLabel(processName: String?): String {
        return when {
            processName.isNullOrEmpty() || processName == TARGET -> "main"
            else -> processName
        }
    }
}
