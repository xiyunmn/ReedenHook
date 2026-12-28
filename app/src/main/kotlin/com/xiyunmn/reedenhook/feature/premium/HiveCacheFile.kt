package com.xiyunmn.reedenhook.feature.premium

import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Pure byte-level inspection and append-only writer for a Hive CE box file.
 *
 * Hard invariants:
 * - Never truncates, deletes, renames or overwrites existing bytes.
 * - Never writes when the caller reports the host box is open or busy.
 * - Never writes when frames are incomplete, checksum-mismatched or use an unknown key format.
 * - Writes happen at most via O_APPEND so concurrent external appends are never overwritten.
 */
internal object HiveCacheFile {
    const val MAX_FILE_SIZE: Long = 16L * 1024L * 1024L
    private const val HIVE_STRING_TYPE = 0x04
    private const val HIVE_INT_TYPE = 0x01
    private const val HIVE_KEY_UINT_TYPE = 0x00
    private const val HIVE_KEY_STRING_TYPE = 0x01
    private val CRC32_TABLE = buildCrc32Table()
    private val STRICT_UTF8 = StandardCharsets.UTF_8.newDecoder()
        .onMalformedInput(CodingErrorAction.REPORT)
        .onUnmappableCharacter(CodingErrorAction.REPORT)

    enum class Status {
        MISSING_OR_EMPTY,
        COMPLETE,
        INCOMPLETE_TAIL,
        CHECKSUM_MISMATCH,
        UNKNOWN_KEY_FORMAT,
        FILE_TOO_LARGE,
        READ_ERROR,
    }

    data class Inspection(
        val status: Status,
        val size: Int,
        val frameCount: Int = 0,
        val targetStateComplete: Boolean = false,
        val detail: String = "",
    )

    enum class WriteOutcome {
        WRITTEN,
        SKIPPED_HOST_BUSY,
        SKIPPED_FILE_CHANGED,
        SKIPPED_FILE_EXISTS,
        FAILED_IO,
    }

    fun inspect(data: ByteArray, cipher: HiveCipher): Inspection {
        if (data.isEmpty()) {
            return Inspection(Status.MISSING_OR_EMPTY, 0)
        }
        if (data.size.toLong() > MAX_FILE_SIZE) {
            return Inspection(Status.FILE_TOO_LARGE, data.size)
        }
        var offset = 0
        var frameCount = 0
        val latestTargetValues = HashMap<String, ByteArray?>()
        while (offset < data.size) {
            val remaining = data.size - offset
            if (remaining < 8) {
                return Inspection(Status.INCOMPLETE_TAIL, data.size, frameCount, detail = "short_tail=$remaining")
            }
            val length = readLeInt(data, offset)
            if (length < 8 || length.toLong() > remaining.toLong()) {
                return Inspection(Status.INCOMPLETE_TAIL, data.size, frameCount, detail = "bad_length=$length@$offset")
            }
            val storedCrc = readLeInt(data, offset + length - 4)
            if (hiveCrc32(data, offset, length - 4, cipher.keyCrc) != storedCrc &&
                hiveCrc32(data, offset, length - 4, 0) != storedCrc
            ) {
                return Inspection(Status.CHECKSUM_MISMATCH, data.size, frameCount, detail = "crc@$offset")
            }
            val keyInfo = readHiveKeyInfo(data, offset, length)
                ?: return Inspection(Status.UNKNOWN_KEY_FORMAT, data.size, frameCount, detail = "key@$offset")

            if (keyInfo.key in cipher.targetKeys) {
                val valueStart = keyInfo.valueOffset
                val valueEnd = offset + length - 4
                if (valueStart == valueEnd) {
                    latestTargetValues[keyInfo.key] = null
                } else {
                    val decoded = runCatching {
                        cipher.decrypt(data, valueStart, valueEnd)
                    }.getOrNull()
                    latestTargetValues[keyInfo.key] = decoded
                }
            }
            offset += length
            frameCount += 1
        }

        val allTargetsComplete = cipher.targetKeys.all { key ->
            val value = latestTargetValues[key]
            value != null && runCatching { cipher.targetValidators.getValue(key)(value) }.getOrDefault(false)
        }
        return Inspection(
            status = Status.COMPLETE,
            size = data.size,
            frameCount = frameCount,
            targetStateComplete = allTargetsComplete,
            detail = if (allTargetsComplete) {
                "intact"
            } else {
                "missing_or_changed_targets=" + (cipher.targetKeys - latestTargetValues.filterValues { it != null }.keys)
            },
        )
    }

    /**
     * Appends [frames] to the end of [file] only when all safety checks hold.
     * Uses O_APPEND via FileOutputStream so it can never overwrite existing bytes.
     */
    fun appendFramesIfSafe(
        file: File,
        expectedSize: Int,
        frames: ByteArray,
        isBoxBusy: () -> Boolean,
    ): WriteOutcome {
        if (expectedSize < 0) {
            return WriteOutcome.SKIPPED_FILE_CHANGED
        }
        return try {
            if (isBoxBusy()) {
                return WriteOutcome.SKIPPED_HOST_BUSY
            }
            val createdNew = expectedSize == 0 && !file.exists()
            if (createdNew) {
                val parent = file.parentFile ?: return WriteOutcome.FAILED_IO
                if (!parent.exists() && !parent.mkdirs()) {
                    return WriteOutcome.FAILED_IO
                }
                if (!file.createNewFile()) {
                    return WriteOutcome.SKIPPED_FILE_EXISTS
                }
            } else {
                if (!file.isFile || file.length() != expectedSize.toLong()) {
                    return WriteOutcome.SKIPPED_FILE_CHANGED
                }
            }
            if (isBoxBusy()) {
                return WriteOutcome.SKIPPED_HOST_BUSY
            }

            FileOutputStream(file, true).use { out ->
                val beforeLength = file.length()
                if (beforeLength != expectedSize.toLong()) {
                    return WriteOutcome.SKIPPED_FILE_CHANGED
                }
                out.write(frames)
                out.fd.sync()
            }
            WriteOutcome.WRITTEN
        } catch (_: Throwable) {
            WriteOutcome.FAILED_IO
        }
    }

    fun readFileOrNull(file: File): ByteArray? {
        return try {
            if (!file.exists()) {
                ByteArray(0)
            } else {
                if (!file.isFile || file.length() > MAX_FILE_SIZE) {
                    return null
                }
                RandomAccessFile(file, "r").use { raf ->
                    val length = raf.length()
                    if (length > MAX_FILE_SIZE || length != file.length()) {
                        return null
                    }
                    val bytes = ByteArray(length.toInt())
                    raf.readFully(bytes)
                    bytes
                }
            }
        } catch (_: Throwable) {
            null
        }
    }

    class HiveCipher(
        private val key: ByteArray,
        targetKeys: Set<String>,
        val targetValidators: Map<String, (ByteArray) -> Boolean>,
    ) {
        val keyCrc: Int = crc32(sha256(key), 0)
        val targetKeys: Set<String> = targetKeys.toSet()

        fun decrypt(data: ByteArray, start: Int, end: Int): ByteArray {
            val encryptedSize = end - start
            require(encryptedSize >= 32 && (encryptedSize - 16) % 16 == 0) { "invalid cipher length" }
            val iv = data.copyOfRange(start, start + 16)
            val payload = data.copyOfRange(start + 16, end)
            val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
            return cipher.doFinal(payload)
        }

        companion object {
            fun encodeString(value: String): ByteArray {
                val raw = value.toByteArray(StandardCharsets.UTF_8)
                return byteArrayOf(HIVE_STRING_TYPE.toByte()) + writeLeInt(raw.size) + raw
            }

            fun encodeInt(value: Long): ByteArray {
                val out = ByteArray(9)
                out[0] = HIVE_INT_TYPE.toByte()
                ByteBuffer.wrap(out, 1, 8).order(ByteOrder.LITTLE_ENDIAN).putDouble(value.toDouble())
                return out
            }

            fun decodeString(typedPlaintext: ByteArray): String {
                require(typedPlaintext.size >= 5 && typedPlaintext[0].toInt() == HIVE_STRING_TYPE)
                val length = readLeInt(typedPlaintext, 1)
                require(length >= 0 && typedPlaintext.size.toLong() == 5L + length.toLong())
                return STRICT_UTF8.decode(ByteBuffer.wrap(typedPlaintext, 5, length)).toString()
            }

            fun decodeInt(typedPlaintext: ByteArray): Long {
                require(typedPlaintext.size == 9 && typedPlaintext[0].toInt() == HIVE_INT_TYPE)
                val doubleValue = ByteBuffer.wrap(typedPlaintext, 1, 8)
                    .order(ByteOrder.LITTLE_ENDIAN)
                    .double
                require(doubleValue.isFinite() && doubleValue == Math.floor(doubleValue))
                return doubleValue.toLong()
            }
        }
    }

    fun buildFrame(keyName: String, encryptedValue: ByteArray, keyCrc: Int): ByteArray {
        val keyBytes = keyName.toByteArray(StandardCharsets.UTF_8)
        require(keyBytes.size <= 0xFF)
        val body = byteArrayOf(HIVE_KEY_STRING_TYPE.toByte(), keyBytes.size.toByte()) + keyBytes + encryptedValue
        val frameLength = 4 + body.size + 4
        val withoutCrc = writeLeInt(frameLength) + body
        return withoutCrc + writeLeInt(hiveCrc32(withoutCrc, 0, withoutCrc.size, keyCrc))
    }

    private fun readHiveKeyInfo(data: ByteArray, frameOffset: Int, frameLength: Int): KeyInfo? {
        var offset = frameOffset + 4
        val valueEnd = frameOffset + frameLength - 4
        if (offset >= valueEnd) {
            return null
        }
        val keyType = data[offset].toInt() and 0xFF
        offset += 1
        return when (keyType) {
            HIVE_KEY_UINT_TYPE -> {
                if (offset + 4 > valueEnd) null else KeyInfo(readLeInt(data, offset).toString(), offset + 4)
            }
            HIVE_KEY_STRING_TYPE -> {
                if (offset >= valueEnd) return null
                val keyLength = data[offset].toInt() and 0xFF
                offset += 1
                if (offset + keyLength > valueEnd) null
                else runCatching {
                    val text = STRICT_UTF8.decode(ByteBuffer.wrap(data, offset, keyLength)).toString()
                    KeyInfo(text, offset + keyLength)
                }.getOrNull()
            }
            else -> null
        }
    }

    private data class KeyInfo(val key: String, val valueOffset: Int)

    internal fun readLeInt(data: ByteArray, offset: Int): Int {
        return (data[offset].toInt() and 0xFF) or
            ((data[offset + 1].toInt() and 0xFF) shl 8) or
            ((data[offset + 2].toInt() and 0xFF) shl 16) or
            ((data[offset + 3].toInt() and 0xFF) shl 24)
    }

    internal fun writeLeInt(value: Int): ByteArray {
        return byteArrayOf(
            (value and 0xFF).toByte(),
            ((value ushr 8) and 0xFF).toByte(),
            ((value ushr 16) and 0xFF).toByte(),
            ((value ushr 24) and 0xFF).toByte(),
        )
    }

    fun crc32(data: ByteArray, initialCrc: Int): Int = hiveCrc32(data, 0, data.size, initialCrc)

    private fun hiveCrc32(data: ByteArray, start: Int, length: Int, initialCrc: Int): Int {
        var crc = initialCrc xor -0x1
        for (index in start until start + length) {
            crc = CRC32_TABLE[(crc xor (data[index].toInt() and 0xFF)) and 0xFF] xor (crc ushr 8)
        }
        return crc xor -0x1
    }

    private fun buildCrc32Table(): IntArray {
        return IntArray(256) { seed ->
            var crc = seed
            repeat(8) {
                crc = if ((crc and 1) != 0) -0x12477ce0 xor (crc ushr 1) else crc ushr 1
            }
            crc
        }
    }

    private fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)
}
