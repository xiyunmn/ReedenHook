package com.xiyunmn.reedenhook.host

/**
 * Host binary and license constants for Reeden >= 2.1.1-beta (build 810).
 *
 * All runtime patches locate targets structurally (no hardcoded RVAs or
 * field-table slots). Dart version and snapshot hash record the verified
 * minimum baseline.
 */
object HostAot {
    const val LIB_APP: String = "libapp.so"
    const val LIB_FLUTTER: String = "libflutter.so"
    const val LIB_FLUTTER_ICU_NAME: String = "flutter_icu"

    /** Verified minimum host Dart AOT baseline (Reeden 2.1.1-beta, build 810). */
    const val DART_VERSION: String = "3.12.2"
    const val SNAPSHOT_HASH: String = "ace654289f5abc240509fc941453ebc5"

    const val LICENSE_HOST_PRIMARY: String = "https://license.reeden.cn/api"
    const val LICENSE_HOST_CN: String = "https://license-cn.reeden.app/api"

    /** Offline license payload values kept free of host anti-tamper tokens. */
    const val FORGE_EMAIL: String = "reader@offline.invalid"
    const val FORGE_LICENSE_KEY: String = "RD-PRO-8F4A-92C1-7E03"
    const val FORGE_ORDER_ID: String = "ord-8f4a92c17e03"
}
