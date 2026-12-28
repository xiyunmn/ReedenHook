package com.xiyunmn.reedenhook.feature.premium

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.nio.charset.StandardCharsets
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

class HiveCacheFileTest {
    @get:Rule
    val tempFolder = TemporaryFolder()

    private val key = hex("776a733c707a7b3c6b676b3956554c32737d6b00000000000000000000000000")

    private val cipher = HiveCacheFile.HiveCipher(
        key = key,
        targetKeys = setOf("license", "reader.config"),
        targetValidators = mapOf(
            "license" to { plain ->
                HiveCacheFile.HiveCipher.decodeString(plain).contains("\"valid\":true")
            },
            "reader.config" to { plain ->
                HiveCacheFile.HiveCipher.decodeString(plain).contains("\"fontSize\":18")
            },
        ),
    )

    @Test
    fun crcConstantMatchesHiveReference() {
        assertEquals(0x2f729bd8.toInt(), cipher.keyCrc)
    }

    @Test
    fun emptyOrMissingFileCreatesOnlyNewContent() {
        val file = File(tempFolder.root, "databases/settings.hive")
        assertTrue(!file.exists())
        val frames = buildEncryptedFrame("license", str("{\"valid\":true}"))
        val outcome = HiveCacheFile.appendFramesIfSafe(file, 0, frames) { false }
        assertEquals(HiveCacheFile.WriteOutcome.WRITTEN, outcome)
        assertArrayEquals(frames, file.readBytes())
        val inspection = HiveCacheFile.inspect(file.readBytes(), cipher)
        assertEquals(HiveCacheFile.Status.COMPLETE, inspection.status)
        assertFalse(inspection.targetStateComplete)

        val missing = buildEncryptedFrame("reader.config", str("{\"fontSize\":18}"))
        val append2 = HiveCacheFile.appendFramesIfSafe(file, file.length().toInt(), missing) { false }
        assertEquals(HiveCacheFile.WriteOutcome.WRITTEN, append2)
        val afterSecond = HiveCacheFile.inspect(file.readBytes(), cipher)
        assertTrue(afterSecond.targetStateComplete)
    }

    @Test
    fun appendOnlyPreservesExistingReaderSettingsPrefixByteForByte() {
        val file = tempFolder.newFile("settings.hive")
        val prefix = buildEncryptedFrame("reader.config", str("{\"fontSize\":18,\"theme\":\"dark\"}")) +
            buildUintKeyFrame(7, HiveCacheFile.HiveCipher.encodeInt(42L)) +
            buildZeroCrcFrame("legacy_crc_zero", str("ok"))
        file.writeBytes(prefix)

        val before = HiveCacheFile.inspect(prefix, cipher)
        assertEquals(HiveCacheFile.Status.COMPLETE, before.status)
        assertFalse(before.targetStateComplete)

        val additions = buildEncryptedFrame("license", str("{\"valid\":true}"))
        val outcome = HiveCacheFile.appendFramesIfSafe(file, prefix.size, additions) { false }
        assertEquals(HiveCacheFile.WriteOutcome.WRITTEN, outcome)

        val after = file.readBytes()
        assertEquals(prefix.size + additions.size, after.size)
        assertArrayEquals(prefix, after.copyOfRange(0, prefix.size))
        assertArrayEquals(additions, after.copyOfRange(prefix.size, after.size))

        val reInspected = HiveCacheFile.inspect(after, cipher)
        assertTrue(reInspected.targetStateComplete)
    }

    @Test
    fun completeStateLeavesFileUnchanged() {
        val file = tempFolder.newFile("settings.hive")
        val data = buildEncryptedFrame("reader.config", str("{\"fontSize\":18}")) +
            buildEncryptedFrame("license", str("{\"valid\":true}"))
        file.writeBytes(data)
        val inspection = HiveCacheFile.inspect(data, cipher)
        assertTrue(inspection.targetStateComplete)
        assertArrayEquals(data, file.readBytes())
    }

    @Test
    fun corruptOrUnknownFormatsAreClassifiedWithoutTouchingFile() {
        val validFrame = buildEncryptedFrame("reader.config", str("{\"fontSize\":18}"))

        val badCrc = validFrame.clone()
        badCrc[badCrc.size - 1] = (badCrc[badCrc.size - 1].toInt() xor 0x01).toByte()
        assertEquals(HiveCacheFile.Status.CHECKSUM_MISMATCH, HiveCacheFile.inspect(badCrc, cipher).status)

        val shortTail = validFrame + byteArrayOf(1, 2, 3, 4)
        assertEquals(HiveCacheFile.Status.INCOMPLETE_TAIL, HiveCacheFile.inspect(shortTail, cipher).status)

        val hugeLength = validFrame.clone()
        System.arraycopy(HiveCacheFile.writeLeInt(0x7FFFFFFF), 0, hugeLength, 0, 4)
        assertEquals(HiveCacheFile.Status.INCOMPLETE_TAIL, HiveCacheFile.inspect(hugeLength, cipher).status)

        val tinyLength = validFrame.clone()
        System.arraycopy(HiveCacheFile.writeLeInt(4), 0, tinyLength, 0, 4)
        assertEquals(HiveCacheFile.Status.INCOMPLETE_TAIL, HiveCacheFile.inspect(tinyLength, cipher).status)

        val unknownKeyType = validFrame.clone()
        unknownKeyType[4] = 0x02
        val fixedCrc = HiveCacheFile.crc32(unknownKeyType.copyOfRange(0, unknownKeyType.size - 4), cipher.keyCrc)
        System.arraycopy(HiveCacheFile.writeLeInt(fixedCrc), 0, unknownKeyType, unknownKeyType.size - 4, 4)
        assertEquals(HiveCacheFile.Status.UNKNOWN_KEY_FORMAT, HiveCacheFile.inspect(unknownKeyType, cipher).status)
    }

    @Test
    fun stringValueLengthMismatchIsRejected() {
        val raw = byteArrayOf(0x04) + HiveCacheFile.writeLeInt(20) + "abc".toByteArray(StandardCharsets.UTF_8)
        assertThrowsIllegalArgument { HiveCacheFile.HiveCipher.decodeString(raw) }
    }

    @Test
    fun tombstoneAndInvalidTargetValueAreNotTreatedAsIntact() {
        val tombstoneFrame = buildFrameRaw("license", ByteArray(0), cipher.keyCrc)
        val data = buildEncryptedFrame("reader.config", str("{\"fontSize\":18}")) + tombstoneFrame
        val inspection = HiveCacheFile.inspect(data, cipher)
        assertEquals(HiveCacheFile.Status.COMPLETE, inspection.status)
        assertFalse(inspection.targetStateComplete)
    }

    @Test
    fun hostBusySkipsAllWritesAndPreservesFile() {
        val dir = tempFolder.newFolder("databases")
        val hiveFile = File(dir, "settings.hive")
        val original = buildEncryptedFrame("reader.config", str("{\"fontSize\":18}"))
        hiveFile.writeBytes(original)

        val outcome = HiveCacheFile.appendFramesIfSafe(hiveFile, original.size, original) { true }
        assertEquals(HiveCacheFile.WriteOutcome.SKIPPED_HOST_BUSY, outcome)
        assertArrayEquals(original, hiveFile.readBytes())

        File(dir, "settings.hivec").writeText("compacting")
        assertTrue(File(dir, "settings.hivec").exists())
    }

    @Test
    fun concurrentFileGrowthBeforeAppendSkipsWithoutOverwriting() {
        val file = tempFolder.newFile("settings.hive")
        val initial = buildEncryptedFrame("reader.config", str("{\"fontSize\":18}"))
        file.writeBytes(initial)
        val hostAppend = buildEncryptedFrame("theme", str("{\"name\":\"sepia\"}"))
        file.appendBytes(hostAppend)
        val combined = (initial + hostAppend).clone()

        val outcome = HiveCacheFile.appendFramesIfSafe(file, initial.size, hostAppend) { false }
        assertEquals(HiveCacheFile.WriteOutcome.SKIPPED_FILE_CHANGED, outcome)
        assertArrayEquals(combined, file.readBytes())
    }

    private fun buildEncryptedFrame(keyName: String, plain: ByteArray): ByteArray {
        return buildFrameRaw(keyName, encrypt(plain), cipher.keyCrc)
    }

    private fun buildFrameRaw(keyName: String, encryptedValue: ByteArray, keyCrc: Int): ByteArray {
        return HiveCacheFile.buildFrame(keyName, encryptedValue, keyCrc)
    }

    private fun buildZeroCrcFrame(keyName: String, plain: ByteArray): ByteArray {
        return buildFrameRaw(keyName, encrypt(plain), 0)
    }

    private fun buildUintKeyFrame(key: Int, plain: ByteArray): ByteArray {
        val encrypted = encrypt(plain)
        val body = byteArrayOf(0) + HiveCacheFile.writeLeInt(key) + encrypted
        val frameLength = 4 + body.size + 4
        val prefix = HiveCacheFile.writeLeInt(frameLength) + body
        return prefix + HiveCacheFile.writeLeInt(HiveCacheFile.crc32(prefix, cipher.keyCrc))
    }

    private fun encrypt(plain: ByteArray): ByteArray {
        val iv = ByteArray(16) { (it + 1).toByte() }
        val c = Cipher.getInstance("AES/CBC/PKCS5Padding")
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
        return iv + c.doFinal(plain)
    }

    private fun str(text: String): ByteArray = HiveCacheFile.HiveCipher.encodeString(text)

    private fun assertThrowsIllegalArgument(block: () -> Unit) {
        try {
            block()
            throw AssertionError("Expected IllegalArgumentException")
        } catch (_: IllegalArgumentException) {
        }
    }

    private fun hex(value: String): ByteArray = ByteArray(value.length / 2) { i ->
        value.substring(i * 2, i * 2 + 2).toInt(16).toByte()
    }
}
