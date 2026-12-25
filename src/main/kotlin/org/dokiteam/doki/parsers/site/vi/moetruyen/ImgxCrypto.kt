package org.dokiteam.doki.parsers.site.vi.moetruyen

import org.json.JSONArray
import org.json.JSONObject
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

internal object ImgxCrypto {
    private val random = SecureRandom()
    private const val GOLDEN = 2654435769L

    fun randomBytes(size: Int): ByteArray = ByteArray(size).also(random::nextBytes)

    fun base64UrlEncode(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    fun base64UrlDecode(value: String): ByteArray = Base64.getUrlDecoder().decode(value)

    class EcdhKeyPair internal constructor(
        private val privateKey: PrivateKey,
        private val rawPublicKey: ByteArray,
    ) {
        val publicKey: String get() = base64UrlEncode(rawPublicKey)

        fun deriveSharedSecret(peerRawPublicKey: ByteArray): ByteArray {
            val peer = rawToP256PublicKey(peerRawPublicKey)
            return KeyAgreement.getInstance("ECDH").run {
                init(privateKey)
                doPhase(peer, true)
                generateSecret()
            }
        }
    }

    fun generateEcdhP256(): EcdhKeyPair {
        val pair = KeyPairGenerator.getInstance("EC").run {
            initialize(ECGenParameterSpec("secp256r1"))
            generateKeyPair()
        }
        return EcdhKeyPair(pair.private, p256PublicKeyToRaw(pair.public as ECPublicKey))
    }

    fun publicKeyHash(publicKeyB64: String): String =
        MessageDigest.getInstance("SHA-256").digest(base64UrlDecode(publicKeyB64)).toHex()

    fun openSealedCapability(keyPair: EcdhKeyPair, sealed: SealedChannel, proof: String): ReaderCapability {
        require(sealed.version == CHANNEL_VERSION) { "IMGX sealed channel invalid" }
        val shared = keyPair.deriveSharedSecret(base64UrlDecode(sealed.publicKey))
        try {
            val plain = aesGcmDecrypt(
                deriveChannelKey(shared, proof),
                base64UrlDecode(sealed.iv),
                channelAad(keyPair.publicKey, sealed.publicKey, proof),
                base64UrlDecode(sealed.ciphertext),
            )
            val array = JSONArray(plain.decodeToString())
            require(array.length() > 0) { "IMGX capability empty" }
            val item = array.getJSONObject(0)
            return ReaderCapability(
                readerInstanceId = item.getString("readerInstanceId"),
                chapterId = item.getLong("chapterId"),
                secret = item.getString("secret"),
            )
        } finally {
            shared.fill(0)
        }
    }

    fun openSealedPages(keyPair: EcdhKeyPair, sealed: SealedChannel, proof: String): List<ImgxPageAccess> {
        require(sealed.version == CHANNEL_VERSION) { "IMGX sealed page channel invalid" }
        val shared = keyPair.deriveSharedSecret(base64UrlDecode(sealed.publicKey))
        try {
            val plain = aesGcmDecrypt(
                deriveChannelKey(shared, proof),
                base64UrlDecode(sealed.iv),
                channelAad(keyPair.publicKey, sealed.publicKey, proof),
                base64UrlDecode(sealed.ciphertext),
            )
            val array = JSONArray(plain.decodeToString())
            return buildList(array.length()) {
                for (i in 0 until array.length()) {
                    val item = array.getJSONObject(i)
                    var grant = item.optJSONObject("grant")?.toImgxGrant()
                    if (grant?.channelKeys != null) {
                        val decrypted = openPageChannelKeys(keyPair, sealed, proof, shared, item, grant)
                        grant = grant.copy(
                            decodeKey = decrypted.decodeKey ?: grant.decodeKey,
                            wrappedDecodeKey = decrypted.wrappedDecodeKey ?: grant.wrappedDecodeKey,
                            wrappedContentKey = decrypted.wrappedContentKey ?: grant.wrappedContentKey,
                            wrappedV4Key = decrypted.wrappedV4Key ?: grant.wrappedV4Key,
                            channelKeys = null,
                        )
                    }
                    add(
                        ImgxPageAccess(
                            pageIndex = item.getInt("pageIndex"),
                            storageKey = item.getString("storageKey"),
                            downloadUrl = item.getString("downloadUrl"),
                            grant = grant,
                        ),
                    )
                }
            }
        } finally {
            shared.fill(0)
        }
    }

    private data class DecryptedKeys(
        val decodeKey: String?,
        val wrappedDecodeKey: String?,
        val wrappedContentKey: String?,
        val wrappedV4Key: String?,
    )

    private fun openPageChannelKeys(
        keyPair: EcdhKeyPair,
        sealed: SealedChannel,
        proof: String,
        shared: ByteArray,
        pageObject: JSONObject,
        grant: ImgxGrant,
    ): DecryptedKeys {
        val channelKeys = requireNotNull(grant.channelKeys)
        require(channelKeys.version == PAGE_KEY_VERSION) {
            "IMGX page key version unsupported: ${channelKeys.version}"
        }
        val pageKey = hkdf(shared, proof.encodeToByteArray(), PAGE_KEY_VERSION.encodeToByteArray(), 32)
        try {
            val pageIndex = pageObject.getInt("pageIndex")
            val storageKey = pageObject.getString("storageKey")
            val aad = """["${channelKeys.version}",["${keyPair.publicKey}","${sealed.publicKey}","$proof"],$pageIndex,"$storageKey","${grant.imageId.orEmpty()}",${grant.issuedAt},${grant.expiresAt},"${grant.nonce.orEmpty()}","${grant.signature.orEmpty()}"]"""
                .encodeToByteArray()
            val plain = aesGcmDecrypt(
                pageKey,
                base64UrlDecode(channelKeys.iv),
                aad,
                base64UrlDecode(channelKeys.ciphertext),
            )
            val value = JSONObject(plain.decodeToString())
            return DecryptedKeys(
                decodeKey = value.optStringOrNull("decodeKey"),
                wrappedDecodeKey = value.optStringOrNull("wrappedDecodeKey"),
                wrappedContentKey = value.optStringOrNull("wrappedContentKey"),
                wrappedV4Key = value.optStringOrNull("wrappedV4Key"),
            )
        } finally {
            pageKey.fill(0)
        }
    }

    fun decodeProtectedPage(encrypted: ByteArray, grant: ImgxGrant, storageKey: String): ByteArray {
        require(encrypted.size > 13 && fourCc(encrypted, 0) == "IMGX") { "IMGX magic invalid" }
        return when (val version = encrypted[4].toInt() and 0xff) {
            2 -> decodeV2(encrypted, grant, storageKey)
            3 -> decodeV3Chain(encrypted, grant, storageKey)
            4 -> {
                val key = unwrapGrantKey(grant, storageKey, "wrappedV4Key")
                try {
                    decodeV4(encrypted, key, grant.imageId.orEmpty(), storageKey)
                } finally {
                    key.fill(0)
                }
            }
            else -> error("IMGX version unsupported: $version")
        }
    }

    private fun decodeV2(encrypted: ByteArray, grant: ImgxGrant, storageKey: String): ByteArray {
        val payload = encrypted.copyOfRange(13, encrypted.size)
        val key = if (grant.wrappedDecodeKey != null) {
            unwrapGrantKey(grant, storageKey, "wrappedDecodeKey")
        } else {
            base64UrlDecode(requireNotNull(grant.decodeKey) { "IMGX decode key missing" })
        }
        try {
            val swaps = IntArray(payload.size)
            var seed = seedFromKey(key)
            for (i in payload.lastIndex downTo 1) {
                seed = xorshift32(seed)
                swaps[i] = (seed % (i + 1)).toInt()
            }
            for (i in 1 until payload.size) {
                val j = swaps[i]
                val temp = payload[i]
                payload[i] = payload[j]
                payload[j] = temp
            }
            payload.indices.forEach { i -> payload[i] = (payload[i].toInt() xor key[i % key.size].toInt()).toByte() }
            return payload
        } finally {
            key.fill(0)
        }
    }

    private fun decodeV3Chain(encrypted: ByteArray, grant: ImgxGrant, storageKey: String): ByteArray {
        val intermediate = decodeV3(encrypted, grant, storageKey)
        val nestedV4 = extractImx4(intermediate) ?: return intermediate
        try {
            val key = unwrapGrantKey(grant, storageKey, "wrappedV4Key")
            try {
                return decodeV4(nestedV4, key, grant.imageId.orEmpty(), storageKey)
            } finally {
                key.fill(0)
            }
        } finally {
            intermediate.fill(0)
        }
    }

    private fun decodeV3(encrypted: ByteArray, grant: ImgxGrant, storageKey: String): ByteArray {
        require(encrypted.size > 41 && encrypted[4].toInt() == 3) { "IMGX v3 payload invalid" }
        val width = readIntBe(encrypted, 5)
        val height = readIntBe(encrypted, 9)
        require(width > 0 && height > 0) { "IMGX v3 dimensions invalid" }
        val key = unwrapGrantKey(grant, storageKey, "wrappedContentKey")
        try {
            val aad = listOf("IMGX-v3", grant.imageId.orEmpty().trim(), storageKey.trimStart('/'), width, height)
                .joinToString(".").encodeToByteArray()
            return aesGcmDecrypt(
                key,
                encrypted.copyOfRange(13, 25),
                aad,
                encrypted.copyOfRange(25, encrypted.size),
            )
        } finally {
            key.fill(0)
        }
    }

    private fun extractImx4(webp: ByteArray): ByteArray? {
        if (webp.size < 12 || fourCc(webp, 0) != "RIFF" || fourCc(webp, 8) != "WEBP") return null
        val view = ByteBuffer.wrap(webp).order(ByteOrder.LITTLE_ENDIAN)
        require(view.getInt(4).toLong() + 8 == webp.size.toLong()) { "IMGX WebP container invalid" }
        var offset = 12
        var count = 0
        var found: ByteArray? = null
        while (offset < webp.size) {
            require(++count <= 1024 && offset + 8 <= webp.size) { "IMGX WebP chunks invalid" }
            val size = view.getInt(offset + 4)
            require(size >= 0) { "IMGX WebP chunk invalid" }
            val end = offset + 8 + size
            val paddedEnd = end + (size and 1)
            require(paddedEnd <= webp.size) { "IMGX WebP chunk truncated" }
            if (fourCc(webp, offset) == "IMX4") {
                require(found == null && size > 78 && fourCc(webp, offset + 8) == "IMGX" && webp[offset + 12].toInt() == 4) {
                    "IMGX protected chunk invalid"
                }
                found = webp.copyOfRange(offset + 8, end)
            }
            offset = paddedEnd
        }
        return found
    }

    private fun decodeV4(payload: ByteArray, key: ByteArray, imageId: String, storageKey: String): ByteArray {
        require(payload.size > 78 && fourCc(payload, 0) == "IMGX" && payload[4].toInt() == 4) {
            "IMGX v4 file invalid"
        }
        val header = payload.copyOfRange(0, 78)
        val derived = hkdf(
            ikm = key,
            salt = header.copyOfRange(13, 45),
            info = "IMGX-v4.envelope".encodeToByteArray(),
            length = 64,
        )
        val envelopeKey = derived.copyOfRange(0, 32)
        val contentKey = derived.copyOfRange(32, 64)
        try {
            val contextJson = """["IMGX-v4","$imageId","${storageKey.trimStart('/')}"]""".encodeToByteArray()
            val envelope = aesGcmDecrypt(
                envelopeKey,
                header.copyOfRange(45, 57),
                header.copyOfRange(0, 57) + contextJson,
                header.copyOfRange(57, 78),
            )
            require(envelope.isNotEmpty()) { "IMGX v4 envelope empty" }
            val profile = envelope[0].toInt() and 0xff
            val body = payload.copyOfRange(78, payload.size)
            val aad = header + contextJson
            return when (profile) {
                1 -> aesGcmDecrypt(contentKey, body.copyOfRange(0, 12), aad, body.copyOfRange(12, body.size))
                2 -> ImgxCiphers.chacha20Poly1305(contentKey, body.copyOfRange(0, 12), body.copyOfRange(12, body.size), aad)
                3 -> ImgxCiphers.xchacha20Poly1305(contentKey, body.copyOfRange(0, 24), body.copyOfRange(24, body.size), aad)
                4 -> ImgxCiphers.xsalsa20Poly1305(contentKey, body, aad)
                5 -> {
                    val plainLength = if (envelope.size >= 5) readIntBe(envelope, 1) else body.size
                    ImgxCiphers.xchachaSecretstream(contentKey, body, aad, plainLength)
                }
                6 -> {
                    val p06 = hkdf(contentKey, ByteArray(32), "IMGX-v4.p06".encodeToByteArray(), 64)
                    try {
                        ImgxCiphers.aesCbcHmacSha512(p06, body, aad)
                    } finally {
                        p06.fill(0)
                    }
                }
                7 -> ImgxCiphers.aesGcmSiv(contentKey, body.copyOfRange(0, 12), body.copyOfRange(12, body.size), aad)
                8 -> {
                    val p08 = hkdf(contentKey, ByteArray(32), "IMGX-v4.p08".encodeToByteArray(), 64)
                    try {
                        ImgxCiphers.aesSiv(p08, body, aad)
                    } finally {
                        p08.fill(0)
                    }
                }
                9 -> ImgxCiphers.aegis256(contentKey, body.copyOfRange(0, 32), body.copyOfRange(32, body.size), aad)
                10 -> ImgxCiphers.aegis128l(contentKey.copyOfRange(0, 16), body.copyOfRange(0, 16), body.copyOfRange(16, body.size), aad)
                else -> error("IMGX v4 profile unsupported: p${profile.toString().padStart(2, '0')}")
            }
        } finally {
            envelopeKey.fill(0)
            contentKey.fill(0)
            derived.fill(0)
        }
    }

    private fun unwrapGrantKey(grant: ImgxGrant, storageKey: String, field: String): ByteArray {
        val encoded = when (field) {
            "wrappedV4Key" -> grant.wrappedV4Key
            "wrappedContentKey" -> grant.wrappedContentKey
            "wrappedDecodeKey" -> grant.wrappedDecodeKey
            else -> null
        } ?: error("IMGX $field missing")
        val wrapped = base64UrlDecode(encoded)
        require(wrapped.size == 32) { "IMGX $field invalid" }
        val descriptor = listOf(
            "IMGX-GRANT-WRAP-v1",
            grant.version?.toString().orEmpty(),
            grant.algorithm.orEmpty(),
            grant.imageId.orEmpty(),
            grant.issuedAt?.toString().orEmpty(),
            grant.expiresAt?.toString().orEmpty(),
            grant.nonce.orEmpty(),
            grant.keyNonce.orEmpty(),
            grant.signature.orEmpty(),
            storageKey.trimStart('/'),
        ).joinToString(".")
        val mask = deriveWrapMask(descriptor, wrapped.size)
        try {
            for (i in wrapped.indices) wrapped[i] = (wrapped[i].toInt() xor mask[i].toInt()).toByte()
            return wrapped
        } finally {
            mask.fill(0)
        }
    }

    private fun deriveWrapMask(input: String, length: Int): ByteArray {
        var hash = fnv1a(input.encodeToByteArray())
        return ByteArray(length) { index ->
            if (index % 4 == 0) hash = xorshift32(hash + index + GOLDEN)
            ((hash ushr ((index % 4) * 8)) and 0xff).toByte()
        }
    }

    private fun fnv1a(bytes: ByteArray): Long {
        var hash = 2166136261L
        for (b in bytes) {
            hash = hash xor (b.toLong() and 0xff)
            hash = (hash * 16777619L) and 0xffffffffL
        }
        return if (hash == 0L) GOLDEN else hash
    }

    private fun xorshift32(input: Long): Long {
        var value = input and 0xffffffffL
        value = value xor ((value shl 13) and 0xffffffffL)
        value = value xor (value ushr 17)
        value = value xor ((value shl 5) and 0xffffffffL)
        return value and 0xffffffffL
    }

    private fun seedFromKey(key: ByteArray): Long {
        val seed = readIntBe(key, 0).toLong() and 0xffffffffL
        return if (seed == 0L) GOLDEN else seed
    }

    private fun channelAad(ownPublic: String, peerPublic: String, proof: String): ByteArray =
        """["$CHANNEL_VERSION","$ownPublic","$peerPublic","$proof"]""".encodeToByteArray()

    private fun deriveChannelKey(shared: ByteArray, proof: String): ByteArray =
        hkdf(shared, proof.encodeToByteArray(), CHANNEL_VERSION.encodeToByteArray(), 32)

    private fun aesGcmDecrypt(key: ByteArray, iv: ByteArray, aad: ByteArray, ciphertext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        cipher.updateAAD(aad)
        return cipher.doFinal(ciphertext)
    }

    internal fun hkdf(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        val actualSalt = if (salt.isEmpty()) ByteArray(mac.macLength) else salt
        mac.init(SecretKeySpec(actualSalt, "HmacSHA256"))
        val prk = mac.doFinal(ikm)
        try {
            mac.init(SecretKeySpec(prk, "HmacSHA256"))
            val output = ByteArray(length)
            var previous = ByteArray(0)
            var written = 0
            var counter = 1
            while (written < length) {
                mac.reset()
                mac.update(previous)
                mac.update(info)
                mac.update(counter.toByte())
                previous = mac.doFinal()
                val count = minOf(previous.size, length - written)
                previous.copyInto(output, written, 0, count)
                written += count
                counter++
            }
            previous.fill(0)
            return output
        } finally {
            prk.fill(0)
        }
    }

    private fun p256PublicKeyToRaw(key: ECPublicKey): ByteArray =
        byteArrayOf(0x04) + key.w.affineX.toUnsignedFixed(32) + key.w.affineY.toUnsignedFixed(32)

    private fun rawToP256PublicKey(raw: ByteArray): ECPublicKey {
        require(raw.size == 65 && raw[0] == 0x04.toByte()) { "Invalid P-256 public key" }
        val params = AlgorithmParameters.getInstance("EC").run {
            init(ECGenParameterSpec("secp256r1"))
            getParameterSpec(ECParameterSpec::class.java)
        }
        val point = ECPoint(
            BigInteger(1, raw.copyOfRange(1, 33)),
            BigInteger(1, raw.copyOfRange(33, 65)),
        )
        return KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(point, params)) as ECPublicKey
    }

    private fun BigInteger.toUnsignedFixed(size: Int): ByteArray {
        val bytes = toByteArray()
        val unsigned = if (bytes.size > 1 && bytes[0] == 0.toByte()) bytes.copyOfRange(1, bytes.size) else bytes
        require(unsigned.size <= size)
        return ByteArray(size).also { unsigned.copyInto(it, size - unsigned.size) }
    }

    private fun readIntBe(bytes: ByteArray, offset: Int): Int = ByteBuffer.wrap(bytes, offset, 4).order(ByteOrder.BIG_ENDIAN).int

    private fun fourCc(bytes: ByteArray, offset: Int): String =
        if (offset + 4 <= bytes.size) String(bytes, offset, 4, Charsets.US_ASCII) else ""

    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it.toInt() and 0xff) }

    private fun JSONObject.optStringOrNull(key: String): String? =
        if (has(key) && !isNull(key)) optString(key).takeIf(String::isNotBlank) else null

    private const val CHANNEL_VERSION = "imgx-reader-channel-v1"
    private const val PAGE_KEY_VERSION = "IMGX-READER-PAGE-KEY-v1"
}
