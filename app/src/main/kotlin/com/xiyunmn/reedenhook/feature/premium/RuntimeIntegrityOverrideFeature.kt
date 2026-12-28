package com.xiyunmn.reedenhook.feature.premium

import android.content.Context
import com.xiyunmn.reedenhook.core.HookApi
import io.github.libxposed.api.XposedModule
import java.io.File
import java.lang.reflect.Modifier
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.util.concurrent.atomic.AtomicInteger
import java.util.zip.ZipFile

/**
 * Dynamically locates and neutralizes Reeden's Java runtime-integrity reporter
 * without depending on R8-obfuscated class or method names.
 *
 * Resolution rule (fail-closed, unique match required across classes*.dex):
 * - Declares a zero-arg native method returning java.util.HashMap or java.util.Map
 * - Declares a single non-static method taking android.content.Context and returning java.util.Map
 */
object RuntimeIntegrityOverrideFeature {
    private const val TAG = "ReedenHook.Integrity"
    private const val ACC_STATIC = 0x0008
    private const val ACC_NATIVE = 0x0100
    private const val DESC_CONTEXT = "Landroid/content/Context;"
    private const val DESC_MAP = "Ljava/util/Map;"
    private const val DESC_HASH_MAP = "Ljava/util/HashMap;"
    private val hits = AtomicInteger(0)

    fun install(module: XposedModule, classLoader: ClassLoader, apkPaths: List<String>): Boolean {
        if (apkPaths.isEmpty()) {
            HookApi.e("Runtime report scan skipped: empty apkPaths (fail-closed)", TAG)
            return false
        }
        val candidates = scanIntegrityReporterCandidates(apkPaths)
        if (candidates == null) {
            HookApi.e(
                "Runtime report dynamic scan aborted due to APK/DEX read error apks=${apkPaths.size} (fail-closed)",
                TAG,
            )
            return false
        }
        if (candidates.size != 1) {
            HookApi.e(
                "Runtime report dynamic scan failed: matches=${candidates.size} " +
                    "apks=${apkPaths.size} (fail-closed)",
                TAG,
            )
            candidates.take(5).forEach { candidate ->
                HookApi.w(
                    "Runtime report candidate: ${candidate.className}.${candidate.reportMethodName}",
                    TAG,
                )
            }
            return false
        }

        val target = candidates.single()
        val reporter = HookApi.findClassOrNull(target.className, classLoader)
        if (reporter == null) {
            HookApi.e("Runtime report class failed to load: ${target.className}", TAG)
            return false
        }

        val hasNativeMethod = reporter.declaredMethods.any { method ->
            Modifier.isNative(method.modifiers) &&
                method.parameterTypes.isEmpty() &&
                Map::class.java.isAssignableFrom(method.returnType)
        }
        val reportMethods = reporter.declaredMethods.filter { method ->
            !Modifier.isStatic(method.modifiers) &&
                Map::class.java.isAssignableFrom(method.returnType) &&
                method.parameterTypes.contentEquals(arrayOf(Context::class.java))
        }
        if (!hasNativeMethod || reportMethods.size != 1) {
            HookApi.e(
                "Runtime report reflection verify failed: class=${target.className} " +
                    "hasNative=$hasNativeMethod reportMethods=${reportMethods.size}",
                TAG,
            )
            return false
        }

        val method = reportMethods.single().apply { isAccessible = true }
        HookApi.i(
            "Runtime report target resolved dynamically: ${reporter.name}.${method.name} " +
                "(native=${target.nativeMethodName})",
            TAG,
        )
        return HookApi.interceptProtective(
            module = module,
            executable = method,
            feature = "RuntimeIntegrity.cleanReport",
            id = "integrity.${reporter.name}.${method.name}",
        ) {
            val count = hits.incrementAndGet()
            if (count == 1 || count % 20 == 0) {
                HookApi.i("Runtime report override hit #$count", TAG)
            }
            cleanReport()
        }
    }

    private fun cleanReport(): Map<String, Any> {
        return linkedMapOf(
            "a" to false,
            "i" to listOf(false, false, false),
            "n" to linkedMapOf(
                "a" to false,
                "m" to false,
                "h" to false,
            ),
        )
    }

    private data class ReporterCandidate(
        val className: String,
        val reportMethodName: String,
        val nativeMethodName: String,
    )

    private fun scanIntegrityReporterCandidates(apkPaths: List<String>): List<ReporterCandidate>? {
        val found = LinkedHashMap<String, ReporterCandidate>()
        for (path in apkPaths.distinct()) {
            val file = File(path)
            if (!file.isFile) {
                HookApi.w("Runtime report APK path missing or unreadable path=$path", TAG)
                return null
            }
            val ok = runCatching {
                ZipFile(file).use { zip ->
                    val entries = zip.entries()
                    while (entries.hasMoreElements()) {
                        val entry = entries.nextElement()
                        if (!entry.isDirectory &&
                            entry.name.startsWith("classes") &&
                            entry.name.endsWith(".dex")
                        ) {
                            val bytes = zip.getInputStream(entry).use { it.readBytes() }
                            scanDex(bytes).forEach { candidate ->
                                found.putIfAbsent(candidate.className, candidate)
                            }
                        }
                    }
                }
            }.onFailure { throwable ->
                HookApi.w("Runtime report DEX scan failed path=$path err=${throwable.message}", TAG)
            }.isSuccess
            if (!ok) {
                return null
            }
        }
        return found.values.toList()
    }

    private fun scanDex(dex: ByteArray): List<ReporterCandidate> {
        if (dex.size < 112 ||
            dex[0] != 'd'.code.toByte() ||
            dex[1] != 'e'.code.toByte() ||
            dex[2] != 'x'.code.toByte() ||
            dex[3] != '\n'.code.toByte()
        ) {
            return emptyList()
        }
        val buf = ByteBuffer.wrap(dex).order(ByteOrder.LITTLE_ENDIAN)
        val stringIdsSize = buf.getInt(56)
        val stringIdsOff = buf.getInt(60)
        val typeIdsSize = buf.getInt(64)
        val typeIdsOff = buf.getInt(68)
        val protoIdsSize = buf.getInt(72)
        val protoIdsOff = buf.getInt(76)
        val methodIdsSize = buf.getInt(88)
        val methodIdsOff = buf.getInt(92)
        val classDefsSize = buf.getInt(96)
        val classDefsOff = buf.getInt(100)

        if (stringIdsSize <= 0 || typeIdsSize <= 0 || protoIdsSize <= 0 ||
            methodIdsSize <= 0 || classDefsSize <= 0
        ) {
            return emptyList()
        }

        val reader = DexReader(dex, buf, stringIdsOff, typeIdsOff, protoIdsOff, methodIdsOff, classDefsOff)
        reader.validateHeaderRanges(
            stringIdsSize,
            typeIdsSize,
            protoIdsSize,
            methodIdsSize,
            classDefsSize,
        )

        var contextTypeIdx = -1
        var mapTypeIdx = -1
        var hashMapTypeIdx = -1
        for (typeIdx in 0 until typeIdsSize) {
            when (reader.typeDescriptor(typeIdx)) {
                DESC_CONTEXT -> contextTypeIdx = typeIdx
                DESC_MAP -> mapTypeIdx = typeIdx
                DESC_HASH_MAP -> hashMapTypeIdx = typeIdx
            }
        }
        if (contextTypeIdx == -1 || mapTypeIdx == -1) {
            return emptyList()
        }

        val nativeMapProtos = BooleanArray(protoIdsSize)
        val contextMapProtos = BooleanArray(protoIdsSize)
        var hasNativeProto = false
        var hasContextProto = false
        for (protoIdx in 0 until protoIdsSize) {
            val base = protoIdsOff + protoIdx * 12
            val returnTypeIdx = buf.getInt(base + 4)
            val paramsOff = buf.getInt(base + 8)
            if (paramsOff == 0 && (returnTypeIdx == hashMapTypeIdx || returnTypeIdx == mapTypeIdx)) {
                nativeMapProtos[protoIdx] = true
                hasNativeProto = true
            } else if (paramsOff != 0 && returnTypeIdx == mapTypeIdx) {
                if (paramsOff < 0 || paramsOff.toLong() + 4L > dex.size) {
                    error("proto paramsOff out of bounds: $paramsOff")
                }
                val paramCount = buf.getInt(paramsOff)
                if (paramCount == 1) {
                    if (paramsOff.toLong() + 8L > dex.size) {
                        error("proto params list truncated: $paramsOff")
                    }
                    val paramTypeIdx = buf.getShort(paramsOff + 4).toInt() and 0xFFFF
                    if (paramTypeIdx == contextTypeIdx) {
                        contextMapProtos[protoIdx] = true
                        hasContextProto = true
                    }
                }
            }
        }
        if (!hasNativeProto || !hasContextProto) {
            return emptyList()
        }

        val results = ArrayList<ReporterCandidate>()
        for (i in 0 until classDefsSize) {
            val classDefOff = classDefsOff + i * 32
            val classTypeIdx = buf.getInt(classDefOff)
            val classDataOff = buf.getInt(classDefOff + 24)
            if (classDataOff == 0) {
                continue
            }

            var cursor = classDataOff
            val staticFieldsSize = reader.readUleb128(cursor).also { cursor = reader.nextCursor }
            val instanceFieldsSize = reader.readUleb128(cursor).also { cursor = reader.nextCursor }
            val directMethodsSize = reader.readUleb128(cursor).also { cursor = reader.nextCursor }
            val virtualMethodsSize = reader.readUleb128(cursor).also { cursor = reader.nextCursor }
            if (staticFieldsSize < 0 || instanceFieldsSize < 0 || directMethodsSize < 0 ||
                virtualMethodsSize < 0 ||
                staticFieldsSize.toLong() + instanceFieldsSize.toLong() + directMethodsSize.toLong() +
                virtualMethodsSize.toLong() > methodIdsSize.toLong() * 4L + 16L
            ) {
                error("Invalid DEX method/field count in class $i")
            }

            repeat(staticFieldsSize + instanceFieldsSize) {
                reader.skipUleb128(cursor).also { cursor = reader.nextCursor }
                reader.skipUleb128(cursor).also { cursor = reader.nextCursor }
            }

            var nativeMethodName: String? = null
            val contextReportMethodNames = ArrayList<String>(2)

            fun inspectMethodList(count: Int) {
                var methodIdx = 0
                repeat(count) {
                    val diff = reader.readUleb128(cursor).also { cursor = reader.nextCursor }
                    val accessFlags = reader.readUleb128(cursor).also { cursor = reader.nextCursor }
                    reader.skipUleb128(cursor).also { cursor = reader.nextCursor } // code_off
                    methodIdx += diff
                    if (methodIdx !in 0 until methodIdsSize) {
                        error("Invalid method_idx=$methodIdx in class $i")
                    }
                    val protoIdx = buf.getShort(methodIdsOff + methodIdx * 8 + 2).toInt() and 0xFFFF
                    if ((accessFlags and ACC_NATIVE) != 0 && nativeMapProtos[protoIdx]) {
                        if (nativeMethodName == null) {
                            nativeMethodName = reader.methodName(methodIdx)
                        }
                    }
                    if ((accessFlags and ACC_STATIC) == 0 && contextMapProtos[protoIdx]) {
                        contextReportMethodNames.add(reader.methodName(methodIdx))
                    }
                }
            }

            inspectMethodList(directMethodsSize)
            inspectMethodList(virtualMethodsSize)

            val matchedNative = nativeMethodName
            if (matchedNative != null && contextReportMethodNames.size == 1) {
                val descriptor = reader.typeDescriptor(classTypeIdx)
                if (descriptor.length > 2 && descriptor.startsWith("L") && descriptor.endsWith(";")) {
                    val className = descriptor.substring(1, descriptor.length - 1).replace('/', '.')
                    results.add(
                        ReporterCandidate(
                            className = className,
                            reportMethodName = contextReportMethodNames.single(),
                            nativeMethodName = matchedNative,
                        ),
                    )
                }
            }
        }
        return results
    }

    private class DexReader(
        private val dex: ByteArray,
        private val buf: ByteBuffer,
        private val stringIdsOff: Int,
        private val typeIdsOff: Int,
        private val protoIdsOff: Int,
        private val methodIdsOff: Int,
        private val classDefsOff: Int,
    ) {
        var nextCursor: Int = 0
            private set

        fun validateHeaderRanges(
            stringIdsSize: Int,
            typeIdsSize: Int,
            protoIdsSize: Int,
            methodIdsSize: Int,
            classDefsSize: Int,
        ) {
            checkRange(stringIdsOff.toLong(), stringIdsSize.toLong(), 4, "stringIds")
            checkRange(typeIdsOff.toLong(), typeIdsSize.toLong(), 4, "typeIds")
            checkRange(protoIdsOff.toLong(), protoIdsSize.toLong(), 12, "protoIds")
            checkRange(methodIdsOff.toLong(), methodIdsSize.toLong(), 8, "methodIds")
            checkRange(classDefsOff.toLong(), classDefsSize.toLong(), 32, "classDefs")
        }

        private fun checkRange(offset: Long, count: Long, stride: Int, label: String) {
            require(count in 0..dex.size.toLong() && offset >= 0L)
            require(count == 0L || count <= (dex.size.toLong() - offset) / stride) {
                "Out-of-bounds DEX $label table"
            }
        }

        fun readUleb128(offset: Int): Int {
            require(offset in 0 until dex.size) { "uleb128 offset out of bounds: $offset" }
            var result = 0
            var shift = 0
            var pos = offset
            while (true) {
                if (shift > 28) {
                    error("uleb128 exceeds 5 bytes at $offset")
                }
                if (pos >= dex.size) {
                    error("truncated uleb128 at $offset")
                }
                val b = dex[pos++].toInt() and 0xFF
                result = result or ((b and 0x7F) shl shift)
                if ((b and 0x80) == 0) {
                    nextCursor = pos
                    return result
                }
                shift += 7
            }
        }

        fun skipUleb128(offset: Int) {
            require(offset in 0 until dex.size) { "uleb128 offset out of bounds: $offset" }
            var pos = offset
            var count = 0
            while (true) {
                if (++count > 5 || pos >= dex.size) {
                    error("invalid uleb128 at $offset")
                }
                if ((dex[pos++].toInt() and 0x80) == 0) {
                    nextCursor = pos
                    return
                }
            }
        }

        fun typeDescriptor(typeIdx: Int): String {
            if (typeIdx !in 0 until stringTableTypeCount()) {
                error("typeIdx out of bounds: $typeIdx")
            }
            val strIdx = buf.getInt(typeIdsOff + typeIdx * 4)
            return stringAt(strIdx)
        }

        fun methodName(methodIdx: Int): String {
            if (methodIdx < 0 || methodIdsOff.toLong() + methodIdx.toLong() * 8L + 8L > dex.size) {
                error("methodIdx out of bounds: $methodIdx")
            }
            val strIdx = buf.getInt(methodIdsOff + methodIdx * 8 + 4)
            return stringAt(strIdx)
        }

        private fun stringAt(strIdx: Int): String {
            if (strIdx < 0 || strIdx >= stringCount()) {
                error("string index out of bounds: $strIdx")
            }
            var pos = buf.getInt(stringIdsOff + strIdx * 4)
            if (pos < 0 || pos >= dex.size) {
                error("string data offset out of bounds")
            }
            // Skip UTF-16 code unit length prefix (ULEB128)
            while ((dex[pos++].toInt() and 0x80) != 0) {
                if (pos >= dex.size) error("unterminated string length prefix")
            }
            val start = pos
            while (pos < dex.size && dex[pos] != 0.toByte()) {
                pos++
            }
            if (pos >= dex.size) error("unterminated string data")
            return String(dex, start, pos - start, StandardCharsets.UTF_8)
        }

        private fun stringCount(): Int = buf.getInt(56)
        private fun stringTableTypeCount(): Int = buf.getInt(64)
    }
}
