package com.xiyunmn.reedenhook.feature.premium

import android.app.Application
import android.content.Context
import android.system.Os
import dalvik.system.BaseDexClassLoader
import com.xiyunmn.reedenhook.core.HookApi
import com.xiyunmn.reedenhook.host.HostAot
import com.xiyunmn.reedenhook.host.HostPackages
import io.github.libxposed.api.XposedInterface
import io.github.libxposed.api.XposedModule
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.OutputStream
import java.lang.reflect.Modifier
import java.net.HttpURLConnection
import java.net.Proxy
import java.net.URL
import java.net.URLConnection
import java.net.URLDecoder
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.Collections
import java.util.Locale
import java.util.WeakHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Reeden (>= 2.1.1-beta) premium license orchestrator.
 *
 * Components:
 * 1. Dynamic runtime-integrity report override (DEX signature scan, no hardcoded obfuscated names)
 * 2. Native network guard (libflutter.so getaddrinfo GOT hook) + Java HTTP fallback
 * 3. Offline Hive license cache guardian (`settings.hive`)
 * 4. Native integrity (`libflutter_icu.so!rt_q`) neutralization + fail-closed license-status bypass
 */
object NetworkLicenseOverrideFeature {
    private const val TAG = "ReedenHook.Network"
    private const val TOKEN = "tok-8f4a92c17e03d4b5"
    private const val DEVICE_ID_FALLBACK = "dev-8f4a92c17e03"
    private const val HIVE_SETTINGS_RELATIVE_PATH = "databases/settings.hive"
    private const val HIVE_SETTINGS_FILE_NAME = "settings.hive"
    private const val HIVE_SETTINGS_LOCK_NAME = "settings.lock"
    private const val HIVE_SETTINGS_COMPACT_NAME = "settings.hivec"
    private const val MAX_LOGGED_HIVE_SKIP_REPEAT = 10
    private val HIVE_KEY = hex("776a733c707a7b3c6b676b3956554c32737d6b00000000000000000000000000")
    private val hiveCipher = HiveCacheFile.HiveCipher(
        key = HIVE_KEY,
        targetKeys = setOf(
            "license",
            "license_key",
            "license.email",
            "license.lastCheckOkTime",
            "license.lastCheckFailedCount",
            "license.accessToken",
        ),
        targetValidators = mapOf(
            "license" to { plain ->
                val value = HiveCacheFile.HiveCipher.decodeString(plain)
                value.contains(""""valid":true""") &&
                    value.contains(""""licenseKey":"${HostAot.FORGE_LICENSE_KEY}"""") &&
                    value.contains(""""token":"$TOKEN"""") &&
                    value.contains(""""tokenReceivedAt":""")
            },
            "license_key" to { plain ->
                HiveCacheFile.HiveCipher.decodeString(plain) == HostAot.FORGE_LICENSE_KEY
            },
            "license.email" to { plain ->
                HiveCacheFile.HiveCipher.decodeString(plain) == HostAot.FORGE_EMAIL
            },
            "license.lastCheckFailedCount" to { plain ->
                HiveCacheFile.HiveCipher.decodeInt(plain) == 0L
            },
            "license.lastCheckOkTime" to { plain ->
                HiveCacheFile.HiveCipher.decodeInt(plain) > 0L
            },
            "license.accessToken" to { plain ->
                HiveCacheFile.HiveCipher.decodeString(plain) == TOKEN
            },
        ),
    )
    private val installed = AtomicBoolean(false)
    private val urlHits = AtomicInteger(0)
    private val responseHits = AtomicInteger(0)
    private val lifecycleLock = Any()
    private val lifecycleGeneration = AtomicInteger(0)
    private val stopSignal = AtomicReference(CountDownLatch(1))
    private val localRepairChecks = AtomicInteger(0)
    private val localRepairWrites = AtomicInteger(0)
    private val networkGuardStarted = AtomicBoolean(false)
    private val localGuardianStarted = AtomicBoolean(false)
    private val integrityOverrideReady = AtomicBoolean(false)
    private val localLicenseReady = AtomicBoolean(false)
    private val orchestratorLock = Any()
    @Volatile
    private var hiveInspectionStopped = false
    private var lastLoggedHiveSkip: String? = null
    private var lastHiveSkipLogCount = 0
    @Volatile
    private var orchestratorState = OrchestratorState.PRIMARY_START
    private val targetConnections = Collections.synchronizedMap(WeakHashMap<Any, String>())
    private val requestBodies = Collections.synchronizedMap(WeakHashMap<Any, ByteArrayOutputStream>())
    private val targetHosts = setOf(
        "license.reeden.cn",
        "license-cn.reeden.app",
    )

    fun install(
        module: XposedModule,
        classLoader: ClassLoader,
        apkPaths: List<String>,
        processName: String,
    ) {
        if (!installed.compareAndSet(false, true)) {
            HookApi.w("NetworkLicenseOverrideFeature already installed", TAG)
            return
        }
        HookApi.i(
            "NetworkLicenseOverrideFeature.install process=${HostPackages.processLabel(processName)}, " +
                "hosts=${targetHosts.joinToString(",")}",
            TAG,
        )
        integrityOverrideReady.set(RuntimeIntegrityOverrideFeature.install(module, classLoader, apkPaths))
        installFlutterLoadHook(module, classLoader)
        if (integrityOverrideReady.get()) {
            installTokenStatusBypassAsync(findNativeLibraryPath(classLoader, HostAot.LIB_FLUTTER_ICU_NAME))
        } else {
            HookApi.w("Skipping native code patches because Java runtime integrity target was not uniquely resolved", TAG)
        }
        startNativeNetworkGuard("feature.install")
        installLocalLicenseRepairHooks(module)
        installUrlHooks(module)
        installConnectionHooks(module, classLoader)
    }

    private fun findNativeLibraryPath(classLoader: ClassLoader, name: String): String? {
        return runCatching {
            (classLoader as? BaseDexClassLoader)?.findLibrary(name)
        }.getOrNull()
    }

    private fun installFlutterLoadHook(module: XposedModule, classLoader: ClassLoader) {
        val flutterJni = HookApi.findClassOrNull(
            "io.flutter.embedding.engine.FlutterJNI",
            classLoader,
        ) ?: return
        val loadLibrary = HookApi.findDeclaredMethodOrNull(
            flutterJni,
            "loadLibrary",
            Context::class.java,
        ) ?: return
        HookApi.hookAfter(
            module = module,
            executable = loadLibrary,
            feature = "Network.FlutterJNI.loadLibrary",
            id = "network.FlutterJNI.loadLibrary",
        ) {
            if (installed.get()) {
                startNativeNetworkGuard("FlutterJNI.loadLibrary.after")
            }
        }
    }

    private fun installTokenStatusBypassAsync(icuLibraryPath: String?) {
        // Neutralize ICU integrity reporting before Dart FFI resolves rt_q.
        val icuCode = NativeNetworkGuard.neutralizeIcuRtq(icuLibraryPath)
        if (icuCode != 0) {
            HookApi.e("Aborting native license bypass because icu rt_q neutralize failed code=$icuCode", TAG)
            return
        }
        val generation: Int
        val latch: CountDownLatch
        synchronized(lifecycleLock) {
            if (!installed.get()) {
                return
            }
            generation = lifecycleGeneration.get()
            latch = stopSignal.get()
        }
        Thread(
            {
                val delays = longArrayOf(
                    0L,
                    10L,
                    20L,
                    40L,
                    80L,
                    160L,
                    320L,
                    640L,
                    1_000L,
                    2_000L,
                    4_000L,
                    8_000L,
                )
                delays.forEachIndexed { index, delayMs ->
                    if (delayMs > 0L && latch.await(delayMs, TimeUnit.MILLISECONDS)) {
                        return@Thread
                    }
                    var shouldContinue = true
                    synchronized(lifecycleLock) {
                        if (!installed.get() || lifecycleGeneration.get() != generation) {
                            return@Thread
                        }
                        if (!isLibLoaded(HostAot.LIB_APP)) {
                            return@synchronized
                        }
                        val rc = NativePremiumUnlock.installLicenseStatusBypass()
                        if (rc == 0 || NativePremiumUnlock.isLicenseStatusBypassInstalled()) {
                            HookApi.i(
                                "license status bypass active attempt=$index code=$rc " +
                                    "status=${NativePremiumUnlock.status()}",
                                TAG,
                            )
                            refreshOrchestratorState("tokenBypass.attempt.$index")
                            shouldContinue = false
                        } else if (rc == -10 || rc == -2 || rc == -3 || rc == -6 ||
                            rc == -12 || rc == -14 || rc == -15 || rc == -16 ||
                            rc == -17 || rc == -20
                        ) {
                            HookApi.w("license status bypass aborted (fail-closed) code=$rc; reverting partial native state", TAG)
                            NativePremiumUnlock.uninstall()
                            shouldContinue = false
                        } else if (index % 2 == 0) {
                            HookApi.w("license status bypass pending attempt=$index code=$rc", TAG)
                        }
                    }
                    if (!shouldContinue) {
                        return@Thread
                    }
                }
                if (!NativePremiumUnlock.isLicenseStatusBypassInstalled()) {
                    NativePremiumUnlock.uninstall()
                }
                HookApi.w("license status bypass finished retries without install", TAG)
            },
            "reeden-cache-init",
        ).apply {
            isDaemon = true
            start()
        }
    }
    private fun installLocalLicenseRepairHooks(module: XposedModule) {
        HookApi.interceptProtective(
            module = module,
            executable = HookApi.findDeclaredMethodOrNull(
                Application::class.java,
                "attach",
                Context::class.java,
            ),
            feature = "Network.Application.attach.localLicenseRepair",
            id = "network.Application.attach.localLicenseRepair",
        ) { chain ->
            startLocalLicenseGuardian(chain.getArg(0) as? Context, "Application.attach.before")
            chain.proceed()
        }

        HookApi.interceptProtective(
            module = module,
            executable = HookApi.findDeclaredMethodOrNull(Application::class.java, "onCreate"),
            feature = "Network.Application.onCreate.localLicenseRepair",
            id = "network.Application.onCreate.localLicenseRepair",
        ) { chain ->
            val result = chain.proceed()
            startLocalLicenseGuardian(chain.getThisObject() as? Context, "Application.onCreate.after")
            result
        }
    }

    private fun startLocalLicenseGuardian(context: Context?, reason: String) {
        val appContext = context?.applicationContext ?: context
        if (appContext == null || appContext.packageName != HostPackages.TARGET || !installed.get()) {
            return
        }

        synchronized(lifecycleLock) {
            if (!installed.get()) {
                return
            }
            startNativeNetworkGuardLocked(reason)
            checkLocalLicenseCacheLocked(appContext, "$reason.immediate")
            if (localGuardianStarted.compareAndSet(false, true)) {
                val generation = lifecycleGeneration.get()
                val latch = stopSignal.get()
                Thread(
                    {
                        // Bounded startup checks only; stops permanently as soon as the host opens the box.
                        val earlyDelays = longArrayOf(250L, 500L, 1_000L, 2_000L, 4_000L)
                        earlyDelays.forEachIndexed { index, delayMs ->
                            if (latch.await(delayMs, TimeUnit.MILLISECONDS)) {
                                return@Thread
                            }
                            synchronized(lifecycleLock) {
                                if (!installed.get() || lifecycleGeneration.get() != generation ||
                                    hiveInspectionStopped
                                ) {
                                    return@Thread
                                }
                                startNativeNetworkGuardLocked("guardian.early.$index")
                                checkLocalLicenseCacheLocked(appContext, "guardian.early.$index.${delayMs}ms")
                            }
                        }
                    },
                    "reeden-cache-check",
                ).apply {
                    isDaemon = true
                    start()
                }
                HookApi.i("local license cache guard started path=${hiveFileFor(appContext).absolutePath}", TAG)
            }
        }
    }

    private fun startNativeNetworkGuard(reason: String) {
        synchronized(lifecycleLock) {
            if (installed.get()) {
                startNativeNetworkGuardLocked(reason)
            }
        }
    }

    private fun startNativeNetworkGuardLocked(reason: String) {
        if (!installed.get() || NativeNetworkGuard.isInstalled()) {
            if (NativeNetworkGuard.isInstalled()) {
                onNetworkGuardReady(reason)
            }
            return
        }
        NativeNetworkGuard.setEnabled(true)
        if (!networkGuardStarted.compareAndSet(false, true)) {
            val code = NativeNetworkGuard.install("$reason.retry")
            if (code == 0 || NativeNetworkGuard.isInstalled()) {
                onNetworkGuardReady("$reason.retry")
            }
            return
        }
        val generation = lifecycleGeneration.get()
        val latch = stopSignal.get()
        Thread(
            {
                val attempts = longArrayOf(0L, 120L, 300L, 700L, 1_500L, 3_000L, 6_000L, 10_000L)
                attempts.forEachIndexed { index, delayMs ->
                    if (delayMs > 0L && latch.await(delayMs, TimeUnit.MILLISECONDS)) {
                        return@Thread
                    }
                    synchronized(lifecycleLock) {
                        if (!installed.get() || lifecycleGeneration.get() != generation) {
                            return@Thread
                        }
                        val code = NativeNetworkGuard.install("$reason.native.$index")
                        if (code == 0 || NativeNetworkGuard.isInstalled()) {
                            onNetworkGuardReady("$reason.native.$index")
                            return@Thread
                        }
                    }
                }
                networkGuardStarted.set(false)
                HookApi.w("NativeNetworkGuard not installed after bounded retries", TAG)
            },
            "reeden-net-init",
        ).apply {
            isDaemon = true
            start()
        }
    }

    /**
     * Returns true if Hive must no longer be inspected/written (host opened box, compaction pending, or read failed fatally).
     */
    private fun isHostHiveOpen(hiveFile: File): Boolean {
        val parent = hiveFile.parentFile ?: return true
        val compactionFile = File(parent, HIVE_SETTINGS_COMPACT_NAME)
        if (compactionFile.exists()) {
            return true
        }
        val fdDir = File("/proc/self/fd")
        val entries = fdDir.listFiles() ?: return true
        for (entry in entries) {
            val target = runCatching { Os.readlink(entry.absolutePath) }.getOrNull() ?: continue
            if (target.endsWith(" (deleted)")) {
                continue
            }
            if (!target.endsWith("/$HIVE_SETTINGS_FILE_NAME") && !target.endsWith("/$HIVE_SETTINGS_LOCK_NAME")) {
                continue
            }
            val targetFile = File(target)
            val sameParent = runCatching {
                targetFile.parentFile?.canonicalFile == parent.canonicalFile
            }.getOrDefault(false)
            if (sameParent) {
                return true
            }
        }
        return false
    }

    private fun checkLocalLicenseCacheLocked(context: Context, reason: String) {
        if (hiveInspectionStopped || !installed.get()) {
            return
        }
        localRepairChecks.incrementAndGet()
        val hiveFile = hiveFileFor(context)
        if (isHostHiveOpen(hiveFile)) {
            hiveInspectionStopped = true
            logHiveSkipThrottled("host_box_open", reason, true)
            return
        }
        val result = repairLocalLicenseLocked(hiveFile, reason)
        handlePrimaryLicenseResult(result)
    }

    private fun repairLocalLicenseLocked(hiveFile: File, reason: String): LocalLicenseResult {
        val skip = { cause: String, markStopped: Boolean ->
            if (markStopped) {
                hiveInspectionStopped = true
            }
            logHiveSkipThrottled(cause, reason, markStopped)
            LocalLicenseResult.skipped(reason, hiveFile.absolutePath, cause)
        }

        if (hiveFile.exists() && hiveFile.length() > HiveCacheFile.MAX_FILE_SIZE) {
            return skip("file_too_large", true)
        }
        val data = HiveCacheFile.readFileOrNull(hiveFile) ?: return skip("read_failed", false)
        val inspection = HiveCacheFile.inspect(data, hiveCipher)
        when (inspection.status) {
            HiveCacheFile.Status.COMPLETE -> Unit
            HiveCacheFile.Status.MISSING_OR_EMPTY -> Unit
            else -> {
                val permanent = inspection.status == HiveCacheFile.Status.FILE_TOO_LARGE
                return skip("hive_${inspection.status.name.lowercase(Locale.US)}:${inspection.detail}", permanent)
            }
        }

        if (inspection.targetStateComplete) {
            localLicenseReady.set(true)
            return LocalLicenseResult(
                status = LocalLicenseStatus.VALID,
                reason = reason,
                path = hiveFile.absolutePath,
                cause = "intact",
            )
        }

        if (isHostHiveOpen(hiveFile)) {
            // Never touch the file once the host box is open. Keep localLicenseReady from disk if known,
            // otherwise let native/token paths keep working; disk state will be re-evaluated next cold start.
            return skip("host_box_open", true)
        }

        val addedFrames = buildLocalLicenseFrames()
        val outcome = HiveCacheFile.appendFramesIfSafe(
            file = hiveFile,
            expectedSize = data.size,
            frames = addedFrames,
            isBoxBusy = { isHostHiveOpen(hiveFile) },
        )
        return when (outcome) {
            HiveCacheFile.WriteOutcome.WRITTEN -> {
                val writes = localRepairWrites.incrementAndGet()
                HookApi.i(
                    "local license cache appended #$writes reason=$reason cause=${inspection.detail} " +
                        "addedBytes=${addedFrames.size} baseBytes=${data.size} path=${hiveFile.absolutePath}",
                    TAG,
                )
                LocalLicenseResult(
                    status = LocalLicenseStatus.REPAIRED,
                    reason = reason,
                    path = hiveFile.absolutePath,
                    cause = inspection.detail,
                )
            }
            HiveCacheFile.WriteOutcome.SKIPPED_HOST_BUSY -> skip("host_box_open_race", true)
            HiveCacheFile.WriteOutcome.SKIPPED_FILE_CHANGED -> skip("file_changed_concurrently", false)
            HiveCacheFile.WriteOutcome.SKIPPED_FILE_EXISTS -> skip("file_created_concurrently", false)
            HiveCacheFile.WriteOutcome.FAILED_IO -> skip("append_io_failed", false)
        }
    }

    private fun logHiveSkipThrottled(cause: String, reason: String, stopped: Boolean) {
        synchronized(lifecycleLock) {
            if (lastLoggedHiveSkip == cause) {
                lastHiveSkipLogCount += 1
                if (lastHiveSkipLogCount < MAX_LOGGED_HIVE_SKIP_REPEAT && !stopped) {
                    return
                }
            } else {
                lastLoggedHiveSkip = cause
                lastHiveSkipLogCount = 0
            }
            HookApi.i(
                "local license cache skipped reason=$reason cause=$cause stopped=$stopped",
                TAG,
            )
        }
    }
    private fun handlePrimaryLicenseResult(result: LocalLicenseResult) {
        when (result.status) {
            LocalLicenseStatus.VALID,
            LocalLicenseStatus.REPAIRED -> {
                localLicenseReady.set(true)
                refreshOrchestratorState("license.${result.status.name.lowercase(Locale.US)}.${result.reason}")
            }
            LocalLicenseStatus.FAILED -> {
                localLicenseReady.set(false)
                refreshOrchestratorState("license.failed.${result.reason}")
            }
            LocalLicenseStatus.SKIPPED -> Unit
        }
    }

    private fun onNetworkGuardReady(reason: String) {
        refreshOrchestratorState("networkGuard.$reason")
    }

    private fun refreshOrchestratorState(reason: String) {
        val networkReady = NativeNetworkGuard.isInstalled()
        val licenseReady = localLicenseReady.get()
        val bypassReady = NativePremiumUnlock.isLicenseStatusBypassInstalled()
        val integrityReady = integrityOverrideReady.get()
        val nextState = when {
            networkReady && licenseReady && bypassReady && integrityReady -> OrchestratorState.PRIMARY_STABLE
            licenseReady -> OrchestratorState.LOCAL_LICENSE_VALID
            networkReady -> OrchestratorState.NETWORK_GUARD_READY
            else -> OrchestratorState.PRIMARY_START
        }
        transitionTo(nextState, reason)
    }

    private fun transitionTo(next: OrchestratorState, reason: String) {
        synchronized(orchestratorLock) {
            val previous = orchestratorState
            if (previous == next) {
                return
            }
            orchestratorState = next
            HookApi.i("orchestrator state $previous -> $next reason=$reason", TAG)
        }
    }

    private fun isLibLoaded(name: String): Boolean {
        return runCatching {
            File("/proc/self/maps").readText().contains(name)
        }.getOrDefault(false)
    }

    private fun hiveFileFor(context: Context): File {
        return File(context.filesDir, HIVE_SETTINGS_RELATIVE_PATH)
    }

    private fun installUrlHooks(module: XposedModule) {
        HookApi.interceptProtective(
            module = module,
            executable = HookApi.findDeclaredMethodOrNull(URL::class.java, "openConnection"),
            feature = "Network.URL.openConnection",
            id = "network.URL.openConnection",
        ) { chain ->
            val result = chain.proceed()
            markConnection(chain.getThisObject() as? URL, result)
            result
        }

        HookApi.interceptProtective(
            module = module,
            executable = HookApi.findDeclaredMethodOrNull(URL::class.java, "openConnection", Proxy::class.java),
            feature = "Network.URL.openConnection.Proxy",
            id = "network.URL.openConnection.Proxy",
        ) { chain ->
            val result = chain.proceed()
            markConnection(chain.getThisObject() as? URL, result)
            result
        }

        HookApi.interceptProtective(
            module = module,
            executable = HookApi.findDeclaredMethodOrNull(URL::class.java, "openStream"),
            feature = "Network.URL.openStream",
            id = "network.URL.openStream",
        ) { chain ->
            val url = chain.getThisObject() as? URL
            if (isTargetUrl(url)) {
                val urlText = url.toString()
                HookApi.i("URL.openStream override hit url=$urlText", TAG)
                responseHits.incrementAndGet()
                ByteArrayInputStream(payloadFor(urlText = urlText, body = null))
            } else {
                chain.proceed()
            }
        }
    }

    private fun installConnectionHooks(module: XposedModule, classLoader: ClassLoader) {
        val classNames = listOf(
            "java.net.URLConnection",
            "java.net.HttpURLConnection",
            "javax.net.ssl.HttpsURLConnection",
            "com.android.okhttp.internal.huc.HttpURLConnectionImpl",
            "com.android.okhttp.internal.huc.HttpsURLConnectionImpl",
            "com.android.okhttp.internal.huc.DelegatingHttpsURLConnection",
        )
        classNames.mapNotNull { findClassOrNull(it, classLoader) }
            .distinct()
            .forEach { clazz ->
                hookNoArg(module, clazz, "connect", "connect") { _, _, urlText ->
                    HookApi.i("connect suppressed url=$urlText", TAG)
                    null
                }
                hookNoArg(module, clazz, "getOutputStream", "getOutputStream") { _, connection, urlText ->
                    HookApi.i("request body recorder attached url=$urlText", TAG)
                    RecordingOutputStream(connection)
                }
                hookNoArg(module, clazz, "getInputStream", "getInputStream") { _, connection, urlText ->
                    responseStream(connection, urlText)
                }
                hookNoArg(module, clazz, "getErrorStream", "getErrorStream") { _, connection, urlText ->
                    responseStream(connection, urlText)
                }
                hookNoArg(module, clazz, "getResponseCode", "getResponseCode") { _, _, urlText ->
                    HookApi.i("responseCode override url=$urlText", TAG)
                    HttpURLConnection.HTTP_OK
                }
                hookNoArg(module, clazz, "getResponseMessage", "getResponseMessage") { _, _, _ ->
                    "OK"
                }
                hookNoArg(module, clazz, "getContentType", "getContentType") { _, _, _ ->
                    "application/json; charset=utf-8"
                }
                hookNoArg(module, clazz, "getContentEncoding", "getContentEncoding") { _, _, _ ->
                    null
                }
                hookNoArg(module, clazz, "getContentLength", "getContentLength") { _, connection, urlText ->
                    payloadFor(connection, urlText).size
                }
                hookNoArg(module, clazz, "getContentLengthLong", "getContentLengthLong") { _, connection, urlText ->
                    payloadFor(connection, urlText).size.toLong()
                }
                hookOneArg(
                    module = module,
                    clazz = clazz,
                    methodName = "getHeaderField",
                    parameterType = String::class.java,
                    idSuffix = "getHeaderField.String",
                ) { chain, connection, urlText ->
                    val key = chain.getArg(0) as? String
                    headerValue(key, payloadFor(connection, urlText).size)
                }
                hookOneArg(
                    module = module,
                    clazz = clazz,
                    methodName = "getHeaderField",
                    parameterType = Int::class.javaPrimitiveType ?: Int::class.java,
                    idSuffix = "getHeaderField.Int",
                ) { chain, connection, urlText ->
                    val index = chain.getArg(0) as? Int ?: return@hookOneArg null
                    indexedHeaderValue(index, payloadFor(connection, urlText).size)
                }
                hookOneArg(
                    module = module,
                    clazz = clazz,
                    methodName = "getHeaderFieldKey",
                    parameterType = Int::class.javaPrimitiveType ?: Int::class.java,
                    idSuffix = "getHeaderFieldKey",
                ) { chain, _, _ ->
                    val index = chain.getArg(0) as? Int ?: return@hookOneArg null
                    indexedHeaderKey(index)
                }
                hookNoArg(module, clazz, "getHeaderFields", "getHeaderFields") { _, connection, urlText ->
                    headerFields(payloadFor(connection, urlText).size)
                }
            }
    }

    private fun hookNoArg(
        module: XposedModule,
        clazz: Class<*>,
        methodName: String,
        idSuffix: String,
        replacement: (XposedInterface.Chain, Any, String) -> Any?,
    ) {
        val method = HookApi.findDeclaredMethodOrNull(clazz, methodName) ?: return
        if (Modifier.isAbstract(method.modifiers)) {
            HookApi.d("Skip abstract hook target: Network.${clazz.name}.$methodName")
            return
        }
        HookApi.interceptProtective(
            module = module,
            executable = method,
            feature = "Network.${clazz.name}.$methodName",
            id = "network.${clazz.name}.$idSuffix",
        ) { chain ->
            val connection = chain.getThisObject() ?: return@interceptProtective chain.proceed()
            val urlText = targetUrlForConnection(connection)
            if (urlText == null) {
                chain.proceed()
            } else {
                replacement(chain, connection, urlText)
            }
        }
    }

    private fun hookOneArg(
        module: XposedModule,
        clazz: Class<*>,
        methodName: String,
        parameterType: Class<*>,
        idSuffix: String,
        replacement: (XposedInterface.Chain, Any, String) -> Any?,
    ) {
        val method = HookApi.findDeclaredMethodOrNull(clazz, methodName, parameterType) ?: return
        if (Modifier.isAbstract(method.modifiers)) {
            HookApi.d("Skip abstract hook target: Network.${clazz.name}.$methodName")
            return
        }
        HookApi.interceptProtective(
            module = module,
            executable = method,
            feature = "Network.${clazz.name}.$methodName",
            id = "network.${clazz.name}.$idSuffix",
        ) { chain ->
            val connection = chain.getThisObject() ?: return@interceptProtective chain.proceed()
            val urlText = targetUrlForConnection(connection)
            if (urlText == null) {
                chain.proceed()
            } else {
                replacement(chain, connection, urlText)
            }
        }
    }

    private fun markConnection(url: URL?, result: Any?) {
        if (!isTargetUrl(url) || result !is URLConnection) {
            return
        }
        val urlText = url.toString()
        targetConnections[result] = urlText
        val count = urlHits.incrementAndGet()
        HookApi.i("license URLConnection marked #$count class=${result.javaClass.name} url=$urlText", TAG)
    }

    private fun responseStream(connection: Any, urlText: String): ByteArrayInputStream {
        val payload = payloadFor(connection, urlText)
        val count = responseHits.incrementAndGet()
        HookApi.i("response body override #$count bytes=${payload.size} url=$urlText", TAG)
        return ByteArrayInputStream(payload)
    }

    private fun payloadFor(connection: Any, urlText: String): ByteArray {
        val body = requestBodies[connection]?.toByteArray()?.toString(StandardCharsets.UTF_8)
        return payloadFor(urlText = urlText, body = body)
    }

    private fun payloadFor(urlText: String, body: String?): ByteArray {
        val request = RequestFields.from(body.orEmpty())
        val licenseKey = request.licenseKey.ifBlank { HostAot.FORGE_LICENSE_KEY }
        val deviceId = request.deviceId.ifBlank { DEVICE_ID_FALLBACK }
        val orderId = request.orderId.ifBlank { HostAot.FORGE_ORDER_ID }
        val email = request.email.ifBlank { HostAot.FORGE_EMAIL }
        val nowSeconds = System.currentTimeMillis() / 1000L
        val licenseObject =
            """{"email":"${json(email)}","licenseKey":"${json(licenseKey)}","license_key":"${json(licenseKey)}","valid":true,"orderId":"${json(orderId)}","order_id":"${json(orderId)}","activatedAt":$nowSeconds,"maxDevices":3,"deviceCount":1,"token":"$TOKEN","tokenReceivedAt":$nowSeconds}"""
        val activationInfo =
            """{"email":"${json(email)}","licenseKey":"${json(licenseKey)}","license_key":"${json(licenseKey)}","deviceId":"${json(deviceId)}","device_id":"${json(deviceId)}","valid":true,"orderId":"${json(orderId)}","order_id":"${json(orderId)}","activatedAt":$nowSeconds,"maxDevices":3,"deviceCount":1,"token":"$TOKEN","tokenReceivedAt":$nowSeconds,"accessToken":"$TOKEN","access_token":"$TOKEN"}"""
        val payload =
            """{"success":true,"code":0,"message":"success","accessToken":"$TOKEN","token":"$TOKEN","url":"${json(urlText)}","activationInfo":$activationInfo,"license":$licenseObject,"data":{"success":true,"code":0,"message":"success","accessToken":"$TOKEN","token":"$TOKEN","activationInfo":$activationInfo,"license":$licenseObject}}"""
        return payload.toByteArray(StandardCharsets.UTF_8)
    }

    private fun buildLocalLicenseFrames(): ByteArray {
        val nowSeconds = System.currentTimeMillis() / 1000L
        val licenseJson =
            """{"email":"${json(HostAot.FORGE_EMAIL)}","licenseKey":"${json(HostAot.FORGE_LICENSE_KEY)}","valid":true,"orderId":"${json(HostAot.FORGE_ORDER_ID)}","activatedAt":$nowSeconds,"maxDevices":3,"deviceCount":1,"token":"$TOKEN","tokenReceivedAt":$nowSeconds}"""
        val frames = listOf(
            buildEncryptedHiveFrame("license", HiveCacheFile.HiveCipher.encodeString(licenseJson)),
            buildEncryptedHiveFrame("license_key", HiveCacheFile.HiveCipher.encodeString(HostAot.FORGE_LICENSE_KEY)),
            buildEncryptedHiveFrame("license.email", HiveCacheFile.HiveCipher.encodeString(HostAot.FORGE_EMAIL)),
            buildEncryptedHiveFrame("license.lastCheckOkTime", HiveCacheFile.HiveCipher.encodeInt(nowSeconds)),
            buildEncryptedHiveFrame("license.lastCheckFailedCount", HiveCacheFile.HiveCipher.encodeInt(0L)),
            buildEncryptedHiveFrame("license.accessToken", HiveCacheFile.HiveCipher.encodeString(TOKEN)),
        )
        return frames.fold(ByteArray(0)) { acc, frame -> acc + frame }
    }

    private fun buildEncryptedHiveFrame(keyName: String, typedPlaintext: ByteArray): ByteArray {
        val iv = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(HIVE_KEY, "AES"), IvParameterSpec(iv))
        val encryptedValue = iv + cipher.doFinal(typedPlaintext)
        return HiveCacheFile.buildFrame(keyName, encryptedValue, hiveCipher.keyCrc)
    }
    private fun targetUrlForConnection(connection: Any): String? {
        targetConnections[connection]?.let { return it }
        val url = (connection as? URLConnection)?.url
        if (!isTargetUrl(url)) {
            return null
        }
        val urlText = url.toString()
        targetConnections[connection] = urlText
        return urlText
    }

    private fun isTargetUrl(url: URL?): Boolean {
        val host = url?.host?.lowercase(Locale.US) ?: return false
        return host in targetHosts
    }

    private fun findClassOrNull(name: String, classLoader: ClassLoader): Class<*>? {
        return runCatching { Class.forName(name, false, classLoader) }
            .recoverCatching { Class.forName(name, false, ClassLoader.getSystemClassLoader()) }
            .recoverCatching { Class.forName(name) }
            .getOrNull()
    }

    private fun headerValue(name: String?, contentLength: Int): String? {
        return when (name?.lowercase(Locale.US)) {
            null -> "HTTP/1.1 200 OK"
            "content-type" -> "application/json; charset=utf-8"
            "content-length" -> contentLength.toString()
            "cache-control" -> "no-store"
            else -> null
        }
    }

    private fun indexedHeaderKey(index: Int): String? {
        return when (index) {
            0 -> null
            1 -> "Content-Type"
            2 -> "Content-Length"
            3 -> "Cache-Control"
            else -> null
        }
    }

    private fun indexedHeaderValue(index: Int, contentLength: Int): String? {
        return when (index) {
            0 -> "HTTP/1.1 200 OK"
            1 -> "application/json; charset=utf-8"
            2 -> contentLength.toString()
            3 -> "no-store"
            else -> null
        }
    }

    private fun headerFields(contentLength: Int): Map<String, List<String>> {
        return linkedMapOf(
            "Content-Type" to listOf("application/json; charset=utf-8"),
            "Content-Length" to listOf(contentLength.toString()),
            "Cache-Control" to listOf("no-store"),
        )
    }

    private fun json(value: String): String {
        return buildString(value.length + 8) {
            value.forEach { char ->
                when (char) {
                    '\\' -> append("\\\\")
                    '"' -> append("\\\"")
                    '\b' -> append("\\b")
                    '\u000C' -> append("\\f")
                    '\n' -> append("\\n")
                    '\r' -> append("\\r")
                    '\t' -> append("\\t")
                    else -> append(char)
                }
            }
        }
    }

    private fun hex(value: String): ByteArray {
        require(value.length % 2 == 0)
        return ByteArray(value.length / 2) { index ->
            value.substring(index * 2, index * 2 + 2).toInt(16).toByte()
        }
    }

    private enum class OrchestratorState {
        PRIMARY_START,
        NETWORK_GUARD_READY,
        LOCAL_LICENSE_VALID,
        PRIMARY_STABLE,
    }

    private enum class LocalLicenseStatus {
        VALID,
        REPAIRED,
        FAILED,
        SKIPPED,
    }

    private data class LocalLicenseResult(
        val status: LocalLicenseStatus,
        val reason: String,
        val path: String?,
        val cause: String,
    ) {
        companion object {
            fun skipped(reason: String, path: String?, cause: String): LocalLicenseResult {
                return LocalLicenseResult(
                    status = LocalLicenseStatus.SKIPPED,
                    reason = reason,
                    path = path,
                    cause = cause,
                )
            }
        }
    }

    private class RecordingOutputStream(private val connection: Any) : OutputStream() {
        private val buffer = requestBodies.getOrPut(connection) { ByteArrayOutputStream() }

        override fun write(b: Int) {
            if (buffer.size() < MAX_CAPTURE_BYTES) {
                buffer.write(b)
            }
        }

        override fun write(b: ByteArray, off: Int, len: Int) {
            if (len <= 0 || buffer.size() >= MAX_CAPTURE_BYTES) {
                return
            }
            val allowed = minOf(len, MAX_CAPTURE_BYTES - buffer.size())
            buffer.write(b, off, allowed)
        }

        override fun flush() = Unit

        override fun close() = Unit

        private companion object {
            const val MAX_CAPTURE_BYTES = 16 * 1024
        }
    }

    private data class RequestFields(
        val email: String,
        val licenseKey: String,
        val deviceId: String,
        val orderId: String,
    ) {
        companion object {
            fun from(text: String): RequestFields {
                return RequestFields(
                    email = firstValue(text, "email"),
                    licenseKey = firstValue(text, "license_key", "licenseKey", "key"),
                    deviceId = firstValue(text, "device_id", "deviceId"),
                    orderId = firstValue(text, "order_id", "orderId"),
                )
            }

            private fun firstValue(text: String, vararg keys: String): String {
                if (text.isBlank()) {
                    return ""
                }
                keys.forEach { key ->
                    jsonValue(text, key)?.let { return it }
                    formValue(text, key)?.let { return it }
                }
                return ""
            }

            private fun jsonValue(text: String, key: String): String? {
                val pattern = Regex(""""${Regex.escape(key)}"\s*:\s*"([^"]*)"""")
                return pattern.find(text)?.groupValues?.getOrNull(1)
            }

            private fun formValue(text: String, key: String): String? {
                val pattern = Regex("""(?:^|[&?])${Regex.escape(key)}=([^&]+)""")
                val raw = pattern.find(text)?.groupValues?.getOrNull(1) ?: return null
                return runCatching { URLDecoder.decode(raw, "UTF-8") }.getOrDefault(raw)
            }
        }
    }
}
