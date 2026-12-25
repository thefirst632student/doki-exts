package org.dokiteam.doki.parsers.site.vi.moetruyen

import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

internal object ImgxCiphers {
    fun chacha20Poly1305(key: ByteArray, nonce: ByteArray, ciphertext: ByteArray, aad: ByteArray): ByteArray {
        require(key.size == 32 && nonce.size == 12 && ciphertext.size >= 16)
        val cipher = Cipher.getInstance("ChaCha20-Poly1305")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "ChaCha20"), IvParameterSpec(nonce))
        cipher.updateAAD(aad)
        return cipher.doFinal(ciphertext)
    }

    fun xchacha20Poly1305(key: ByteArray, nonce: ByteArray, ciphertext: ByteArray, aad: ByteArray): ByteArray {
        require(key.size == 32 && nonce.size == 24)
        val subkey = hChaCha20(key, nonce.copyOfRange(0, 16))
        try {
            val shortNonce = ByteArray(12)
            nonce.copyInto(shortNonce, 4, 16, 24)
            return chacha20Poly1305(subkey, shortNonce, ciphertext, aad)
        } finally {
            subkey.fill(0)
        }
    }

    fun aesCbcHmacSha512(key: ByteArray, body: ByteArray, aad: ByteArray): ByteArray {
        require(key.size == 64 && body.size > 48)
        val iv = body.copyOfRange(0, 16)
        val ciphertext = body.copyOfRange(16, body.size - 32)
        val suppliedMac = body.copyOfRange(body.size - 32, body.size)
        val macKey = key.copyOfRange(0, 32)
        val encKey = key.copyOfRange(32, 64)
        try {
            val length = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(aad.size * 8L).array()
            val hmac = Mac.getInstance("HmacSHA512")
            hmac.init(SecretKeySpec(macKey, "HmacSHA512"))
            val expected = hmac.doFinal(aad + iv + ciphertext + length).copyOf(32)
            require(MessageDigest.isEqual(suppliedMac, expected)) { "IMGX p06 authentication failed" }
            val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(encKey, "AES"), IvParameterSpec(iv))
            return cipher.doFinal(ciphertext)
        } finally {
            macKey.fill(0)
            encKey.fill(0)
        }
    }

    fun aesSiv(key: ByteArray, ciphertext: ByteArray, vararg aad: ByteArray): ByteArray {
        require((key.size == 32 || key.size == 64) && ciphertext.size >= 16)
        val half = key.size / 2
        val macKey = key.copyOfRange(0, half)
        val encKey = key.copyOfRange(half, key.size)
        try {
            val tag = ciphertext.copyOfRange(0, 16)
            val ctrIv = tag.copyOf().apply {
                this[8] = (this[8].toInt() and 0x7f).toByte()
                this[12] = (this[12].toInt() and 0x7f).toByte()
            }
            val plain = aesCtr(encKey, ctrIv, ciphertext.copyOfRange(16, ciphertext.size))
            val expected = s2v(macKey, aad.toList(), plain)
            require(MessageDigest.isEqual(tag, expected)) { "AES-SIV authentication failed" }
            return plain
        } finally {
            macKey.fill(0)
            encKey.fill(0)
        }
    }

    fun aesGcmSiv(key: ByteArray, nonce: ByteArray, ciphertext: ByteArray, aad: ByteArray): ByteArray {
        require((key.size == 16 || key.size == 32) && nonce.size == 12 && ciphertext.size >= 16)
        val data = ciphertext.copyOfRange(0, ciphertext.size - 16)
        val tag = ciphertext.copyOfRange(ciphertext.size - 16, ciphertext.size)
        val (authKey, encKey) = gcmSivSubkeys(key, nonce)
        try {
            val counter = tag.copyOf().apply { this[15] = (this[15].toInt() or 0x80).toByte() }
            val plain = gcmSivCtr(encKey, counter, data)
            val synthetic = polyval(authKey, aad, plain)
            for (i in 0 until 12) synthetic[i] = (synthetic[i].toInt() xor nonce[i].toInt()).toByte()
            synthetic[15] = (synthetic[15].toInt() and 0x7f).toByte()
            val expected = aesEcb(encKey, synthetic)
            require(MessageDigest.isEqual(tag, expected)) { "AES-GCM-SIV authentication failed" }
            return plain
        } finally {
            authKey.fill(0)
            encKey.fill(0)
        }
    }

    fun xsalsa20Poly1305(key: ByteArray, body: ByteArray, aad: ByteArray): ByteArray {
        require(key.size == 32 && body.size > 48)
        val nonce = body.copyOfRange(0, 24)
        val decrypted = secretboxOpen(body.copyOfRange(24, body.size), nonce, key)
        val aadHash = MessageDigest.getInstance("SHA-256").digest(aad)
        require(decrypted.size >= 32 && MessageDigest.isEqual(aadHash, decrypted.copyOfRange(0, 32))) {
            "IMGX p04 context authentication failed"
        }
        return decrypted.copyOfRange(32, decrypted.size)
    }

    fun xchachaSecretstream(key: ByteArray, body: ByteArray, aad: ByteArray, plainBytes: Int): ByteArray {
        require(key.size == 32 && body.size > 24 && plainBytes >= 0)
        val state = SecretStreamState(
            key = hChaCha20(key, body.copyOfRange(0, 16)),
            nonceTail = body.copyOfRange(16, 24),
            counter = 1,
        )
        try {
            val output = ByteArray(plainBytes)
            var inputOffset = 24
            var outputOffset = 0
            while (outputOffset < plainBytes) {
                val chunkLength = minOf(262144, plainBytes - outputOffset)
                require(inputOffset + chunkLength + 17 <= body.size) { "IMGX p05 stream truncated" }
                val chunk = body.copyOfRange(inputOffset, inputOffset + chunkLength + 17)
                val (message, tag) = secretStreamPull(state, chunk, aad)
                message.copyInto(output, outputOffset)
                val wanted = if (outputOffset + chunkLength == plainBytes) 3 else 0
                require(tag == wanted) { "IMGX p05 stream tag mismatch" }
                inputOffset += chunkLength + 17
                outputOffset += chunkLength
            }
            return output
        } finally {
            state.key.fill(0)
            state.nonceTail.fill(0)
        }
    }

    fun aegis256(key: ByteArray, nonce: ByteArray, ciphertext: ByteArray, aad: ByteArray): ByteArray {
        require(key.size == 32 && nonce.size == 32 && ciphertext.size >= 32)
        val k0 = key.copyOfRange(0, 16)
        val k1 = key.copyOfRange(16, 32)
        val n0 = nonce.copyOfRange(0, 16)
        val n1 = nonce.copyOfRange(16, 32)
        val state = arrayOf(
            xor16(k0, n0), xor16(k1, n1), AEGIS_C1.copyOf(), AEGIS_C0.copyOf(),
            xor16(k0, AEGIS_C0), xor16(k1, AEGIS_C1),
        )
        val k0n0 = xor16(k0, n0)
        val k1n1 = xor16(k1, n1)
        repeat(4) {
            aegis256Update(state, k0); aegis256Update(state, k1)
            aegis256Update(state, k0n0); aegis256Update(state, k1n1)
        }
        var off = 0
        while (off < aad.size) {
            val block = ByteArray(16)
            aad.copyInto(block, 0, off, minOf(off + 16, aad.size))
            aegis256Update(state, block)
            off += 16
        }
        val messageLength = ciphertext.size - 32
        val message = ByteArray(messageLength)
        var i = 0
        while (i + 16 <= messageLength) {
            val plain = xor16(ciphertext.copyOfRange(i, i + 16), aegis256Mask(state))
            plain.copyInto(message, i)
            aegis256Update(state, plain)
            i += 16
        }
        if (i < messageLength) {
            val rem = messageLength - i
            val block = ByteArray(16)
            ciphertext.copyInto(block, 0, i, messageLength)
            val plainBlock = xor16(block, aegis256Mask(state))
            plainBlock.copyInto(message, i, 0, rem)
            val paddedPlain = ByteArray(16)
            message.copyInto(paddedPlain, 0, i, messageLength)
            aegis256Update(state, paddedPlain)
        }
        val expected = aegis256Finalize(state, aad.size * 8L, messageLength * 8L)
        val tag = ciphertext.copyOfRange(messageLength, ciphertext.size)
        require(MessageDigest.isEqual(expected, tag)) { "AEGIS-256 authentication failed" }
        return message
    }

    fun aegis128l(key: ByteArray, nonce: ByteArray, ciphertext: ByteArray, aad: ByteArray): ByteArray {
        require(key.size == 16 && nonce.size == 16 && ciphertext.size >= 32)
        val kn = xor16(key, nonce)
        val state = arrayOf(
            kn, AEGIS_C1.copyOf(), AEGIS_C0.copyOf(), AEGIS_C1.copyOf(), kn.copyOf(),
            xor16(key, AEGIS_C0), xor16(key, AEGIS_C1), xor16(key, AEGIS_C0),
        )
        repeat(10) { aegis128Update(state, nonce, key) }
        var off = 0
        while (off < aad.size) {
            val a = ByteArray(16)
            val b = ByteArray(16)
            aad.copyInto(a, 0, off, minOf(off + 16, aad.size))
            if (off + 16 < aad.size) aad.copyInto(b, 0, off + 16, minOf(off + 32, aad.size))
            aegis128Update(state, a, b)
            off += 32
        }
        val messageLength = ciphertext.size - 32
        val message = ByteArray(messageLength)
        var i = 0
        while (i + 32 <= messageLength) {
            val masks = aegis128Masks(state)
            val a = xor16(ciphertext.copyOfRange(i, i + 16), masks.first)
            val b = xor16(ciphertext.copyOfRange(i + 16, i + 32), masks.second)
            a.copyInto(message, i); b.copyInto(message, i + 16)
            aegis128Update(state, a, b)
            i += 32
        }
        if (i < messageLength) {
            val rem = messageLength - i
            val padded = ByteArray(32)
            ciphertext.copyInto(padded, 0, i, messageLength)
            val masks = aegis128Masks(state)
            val a = xor16(padded.copyOfRange(0, 16), masks.first)
            val b = xor16(padded.copyOfRange(16, 32), masks.second)
            val both = a + b
            both.copyInto(message, i, 0, rem)
            val plainPadded = ByteArray(32)
            message.copyInto(plainPadded, 0, i, messageLength)
            aegis128Update(state, plainPadded.copyOfRange(0, 16), plainPadded.copyOfRange(16, 32))
        }
        val expected = aegis128Finalize(state, aad.size * 8L, messageLength * 8L)
        val tag = ciphertext.copyOfRange(messageLength, ciphertext.size)
        require(MessageDigest.isEqual(expected, tag)) { "AEGIS-128L authentication failed" }
        return message
    }

    // ---- AES-SIV ----
    private fun s2v(key: ByteArray, aad: List<ByteArray>, plaintext: ByteArray): ByteArray {
        var d = cmac(key, ByteArray(16))
        for (part in aad.filter(ByteArray::isNotEmpty)) d = xor16(gfDouble(d), cmac(key, part))
        val finalInput = if (plaintext.size >= 16) {
            plaintext.copyOf().also { out ->
                val pos = out.size - 16
                for (i in 0 until 16) out[pos + i] = (out[pos + i].toInt() xor d[i].toInt()).toByte()
            }
        } else {
            val padded = ByteArray(16)
            plaintext.copyInto(padded)
            padded[plaintext.size] = 0x80.toByte()
            xor16(gfDouble(d), padded)
        }
        return cmac(key, finalInput)
    }

    private fun cmac(key: ByteArray, message: ByteArray): ByteArray {
        val l = aesEcb(key, ByteArray(16))
        val k1 = gfDouble(l)
        val k2 = gfDouble(k1)
        val complete = message.isNotEmpty() && message.size % 16 == 0
        val blockCount = if (message.isEmpty()) 1 else (message.size + 15) / 16
        var state = ByteArray(16)
        for (blockIndex in 0 until blockCount - 1) {
            val block = message.copyOfRange(blockIndex * 16, blockIndex * 16 + 16)
            state = aesEcb(key, xor16(state, block))
        }
        val last = ByteArray(16)
        val start = (blockCount - 1) * 16
        val remaining = (message.size - start).coerceAtLeast(0)
        if (complete) {
            message.copyInto(last, 0, start, start + 16)
            for (i in 0 until 16) last[i] = (last[i].toInt() xor k1[i].toInt()).toByte()
        } else {
            if (remaining > 0) message.copyInto(last, 0, start, message.size)
            last[remaining] = 0x80.toByte()
            for (i in 0 until 16) last[i] = (last[i].toInt() xor k2[i].toInt()).toByte()
        }
        return aesEcb(key, xor16(state, last))
    }

    private fun gfDouble(input: ByteArray): ByteArray {
        val out = ByteArray(16)
        var carry = 0
        for (i in 15 downTo 0) {
            val value = input[i].toInt() and 0xff
            out[i] = (((value shl 1) or carry) and 0xff).toByte()
            carry = value ushr 7
        }
        if (carry != 0) out[15] = (out[15].toInt() xor 0x87).toByte()
        return out
    }

    private fun aesCtr(key: ByteArray, iv: ByteArray, input: ByteArray): ByteArray {
        val counter = iv.copyOf()
        val out = ByteArray(input.size)
        var offset = 0
        while (offset < input.size) {
            val stream = aesEcb(key, counter)
            val n = minOf(16, input.size - offset)
            for (i in 0 until n) out[offset + i] = (input[offset + i].toInt() xor stream[i].toInt()).toByte()
            for (i in 15 downTo 0) {
                val v = (counter[i].toInt() and 0xff) + 1
                counter[i] = v.toByte()
                if (v <= 0xff) break
            }
            offset += n
        }
        return out
    }

    // ---- AES-GCM-SIV ----
    private fun gcmSivSubkeys(masterKey: ByteArray, nonce: ByteArray): Pair<ByteArray, ByteArray> {
        val encSize = if (masterKey.size == 32) 32 else 16
        val pieces = 2 + encSize / 8
        val material = ByteArray(pieces * 8)
        for (i in 0 until pieces) {
            val block = ByteArray(16)
            block[0] = i.toByte(); block[1] = (i ushr 8).toByte(); block[2] = (i ushr 16).toByte(); block[3] = (i ushr 24).toByte()
            nonce.copyInto(block, 4)
            aesEcb(masterKey, block).copyInto(material, i * 8, 0, 8)
        }
        return material.copyOfRange(0, 16) to material.copyOfRange(16, 16 + encSize)
    }

    private fun gcmSivCtr(key: ByteArray, initial: ByteArray, input: ByteArray): ByteArray {
        val counter = initial.copyOf()
        val out = ByteArray(input.size)
        var off = 0
        while (off < input.size) {
            val stream = aesEcb(key, counter)
            val n = minOf(16, input.size - off)
            for (i in 0 until n) out[off + i] = (input[off + i].toInt() xor stream[i].toInt()).toByte()
            var v = (counter[0].toInt() and 0xff) or ((counter[1].toInt() and 0xff) shl 8) or
                ((counter[2].toInt() and 0xff) shl 16) or ((counter[3].toInt() and 0xff) shl 24)
            v++
            counter[0] = v.toByte(); counter[1] = (v ushr 8).toByte(); counter[2] = (v ushr 16).toByte(); counter[3] = (v ushr 24).toByte()
            off += n
        }
        return out
    }

    private fun polyval(authKey: ByteArray, aad: ByteArray, plain: ByteArray): ByteArray {
        val inverse = ByteArray(16).apply { this[0] = 1; this[14] = 4; this[15] = 0x92.toByte() }
        val h = gf128Multiply(authKey, inverse)
        var lo = 0L
        var hi = 0L
        fun absorb(data: ByteArray) {
            var off = 0
            while (off < data.size) {
                val block = ByteArray(16)
                val n = minOf(16, data.size - off)
                data.copyInto(block, 0, off, off + n)
                val (x0, x1) = le128(block)
                val p = gf128Multiply(lo xor x0, hi xor x1, h[0], h[1])
                lo = p[0]; hi = p[1]
                off += 16
            }
        }
        absorb(aad); absorb(plain)
        val lengths = ByteArray(16)
        putLe64(lengths, 0, aad.size * 8L); putLe64(lengths, 8, plain.size * 8L)
        absorb(lengths)
        return fromLe128(lo, hi)
    }

    private fun gf128Multiply(a: ByteArray, b: ByteArray): LongArray {
        val aa = le128(a); val bb = le128(b)
        return gf128Multiply(aa.first, aa.second, bb.first, bb.second)
    }

    private fun gf128Multiply(aLo: Long, aHi: Long, bLo: Long, bHi: Long): LongArray {
        val r = LongArray(4)
        var x0 = aLo; var x1 = aHi; var x2 = 0L; var x3 = 0L
        for (i in 0 until 128) {
            val bit = if (i < 64) (bLo ushr i) and 1 else (bHi ushr (i - 64)) and 1
            if (bit != 0L) { r[0] = r[0] xor x0; r[1] = r[1] xor x1; r[2] = r[2] xor x2; r[3] = r[3] xor x3 }
            x3 = (x3 shl 1) or (x2 ushr 63); x2 = (x2 shl 1) or (x1 ushr 63); x1 = (x1 shl 1) or (x0 ushr 63); x0 = x0 shl 1
        }
        for (bit in 255 downTo 128) if (((r[bit ushr 6] ushr (bit and 63)) and 1) != 0L) {
            flip(r, bit); flip(r, bit - 1); flip(r, bit - 2); flip(r, bit - 7); flip(r, bit - 128)
        }
        return longArrayOf(r[0], r[1])
    }

    private fun flip(values: LongArray, bit: Int) { values[bit ushr 6] = values[bit ushr 6] xor (1L shl (bit and 63)) }
    private fun le128(bytes: ByteArray): Pair<Long, Long> {
        var lo = 0L; var hi = 0L
        for (i in 0..7) { lo = lo or ((bytes[i].toLong() and 0xff) shl (8 * i)); hi = hi or ((bytes[8 + i].toLong() and 0xff) shl (8 * i)) }
        return lo to hi
    }
    private fun fromLe128(lo: Long, hi: Long): ByteArray = ByteArray(16).also { out ->
        for (i in 0..7) { out[i] = (lo ushr (8 * i)).toByte(); out[8 + i] = (hi ushr (8 * i)).toByte() }
    }
    private fun putLe64(out: ByteArray, off: Int, value: Long) { for (i in 0..7) out[off + i] = (value ushr (8 * i)).toByte() }

    // ---- ChaCha / secretstream ----
    private data class SecretStreamState(var key: ByteArray, val nonceTail: ByteArray, var counter: Int)

    private fun hChaCha20(key: ByteArray, nonce: ByteArray): ByteArray {
        require(key.size == 32 && nonce.size == 16)
        val state = IntArray(16)
        state[0] = 0x61707865; state[1] = 0x3320646e; state[2] = 0x79622d32; state[3] = 0x6b206574
        val kb = ByteBuffer.wrap(key).order(ByteOrder.LITTLE_ENDIAN)
        for (i in 0 until 8) state[4 + i] = kb.getInt(i * 4)
        val nb = ByteBuffer.wrap(nonce).order(ByteOrder.LITTLE_ENDIAN)
        for (i in 0 until 4) state[12 + i] = nb.getInt(i * 4)
        val work = state.copyOf()
        repeat(10) { chachaRoundPair(work) }
        return ByteArray(32).also { out ->
            val bb = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN)
            for (i in 0 until 4) bb.putInt(i * 4, work[i])
            for (i in 0 until 4) bb.putInt(16 + i * 4, work[12 + i])
        }
    }

    private fun chachaBlock(key: ByteArray, counter: Int, nonce: ByteArray): ByteArray {
        val state = IntArray(16)
        state[0] = 0x61707865; state[1] = 0x3320646e; state[2] = 0x79622d32; state[3] = 0x6b206574
        val kb = ByteBuffer.wrap(key).order(ByteOrder.LITTLE_ENDIAN)
        for (i in 0 until 8) state[4 + i] = kb.getInt(i * 4)
        state[12] = counter
        val nb = ByteBuffer.wrap(nonce).order(ByteOrder.LITTLE_ENDIAN)
        state[13] = nb.getInt(0); state[14] = nb.getInt(4); state[15] = nb.getInt(8)
        val work = state.copyOf()
        repeat(10) { chachaRoundPair(work) }
        return ByteArray(64).also { out ->
            val bb = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN)
            for (i in 0 until 16) bb.putInt(i * 4, work[i] + state[i])
        }
    }

    private fun chachaRoundPair(s: IntArray) {
        qr(s, 0, 4, 8, 12); qr(s, 1, 5, 9, 13); qr(s, 2, 6, 10, 14); qr(s, 3, 7, 11, 15)
        qr(s, 0, 5, 10, 15); qr(s, 1, 6, 11, 12); qr(s, 2, 7, 8, 13); qr(s, 3, 4, 9, 14)
    }
    private fun qr(s: IntArray, a: Int, b: Int, c: Int, d: Int) {
        s[a] += s[b]; s[d] = Integer.rotateLeft(s[d] xor s[a], 16)
        s[c] += s[d]; s[b] = Integer.rotateLeft(s[b] xor s[c], 12)
        s[a] += s[b]; s[d] = Integer.rotateLeft(s[d] xor s[a], 8)
        s[c] += s[d]; s[b] = Integer.rotateLeft(s[b] xor s[c], 7)
    }

    private fun chachaXor(key: ByteArray, nonce: ByteArray, input: ByteArray, initialCounter: Int): ByteArray {
        val out = ByteArray(input.size)
        var off = 0; var counter = initialCounter
        while (off < input.size) {
            val stream = chachaBlock(key, counter++, nonce)
            val n = minOf(64, input.size - off)
            for (i in 0 until n) out[off + i] = (input[off + i].toInt() xor stream[i].toInt()).toByte()
            off += n
        }
        return out
    }

    private fun secretStreamNonce(counter: Int, tail: ByteArray): ByteArray = ByteArray(12).also { n ->
        n[0] = counter.toByte(); n[1] = (counter ushr 8).toByte(); n[2] = (counter ushr 16).toByte(); n[3] = (counter ushr 24).toByte()
        tail.copyInto(n, 4)
    }

    private fun secretStreamPull(state: SecretStreamState, input: ByteArray, aad: ByteArray): Pair<ByteArray, Int> {
        require(input.size >= 17)
        val messageLength = input.size - 17
        val nonce = secretStreamNonce(state.counter, state.nonceTail)
        val polyKey = chachaXor(state.key, nonce, ByteArray(64), 0).copyOfRange(0, 32)
        try {
            val encMarkerBlock = ByteArray(64).apply { this[0] = input[0] }
            val markerStream = chachaXor(state.key, nonce, encMarkerBlock, 1)
            val tag = markerStream[0].toInt() and 0xff
            markerStream[0] = input[0]
            val encryptedMessage = input.copyOfRange(1, 1 + messageLength)
            val aadPad = ByteArray((16 - aad.size % 16) % 16)
            val cipherPad = ByteArray(messageLength % 16)
            val lengths = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN)
                .putLong(aad.size.toLong()).putLong((64L + messageLength)).array()
            val expected = poly1305(polyKey, aad + aadPad + markerStream + encryptedMessage + cipherPad + lengths)
            val supplied = input.copyOfRange(1 + messageLength, input.size)
            require(MessageDigest.isEqual(expected, supplied)) { "IMGX p05 authentication failed" }
            val message = chachaXor(state.key, nonce, encryptedMessage, 2)
            for (i in 0 until 8) state.nonceTail[i] = (state.nonceTail[i].toInt() xor supplied[i].toInt()).toByte()
            state.counter++
            if ((tag and 2) != 0 || state.counter == 0) secretStreamRekey(state)
            return message to tag
        } finally {
            polyKey.fill(0)
        }
    }

    private fun secretStreamRekey(state: SecretStreamState) {
        val nonce = secretStreamNonce(state.counter, state.nonceTail)
        val material = chachaXor(state.key, nonce, state.key + state.nonceTail, 0)
        state.key.fill(0)
        state.key = material.copyOfRange(0, 32)
        material.copyInto(state.nonceTail, 0, 32, 40)
        state.counter = 1
    }

    // ---- XSalsa20 / Poly1305 ----
    private fun secretboxOpen(ciphertext: ByteArray, nonce: ByteArray, key: ByteArray): ByteArray {
        require(nonce.size == 24 && key.size == 32 && ciphertext.size >= 16)
        val supplied = ciphertext.copyOfRange(0, 16)
        val ct = ciphertext.copyOfRange(16, ciphertext.size)
        val subkey = hSalsa20(key, nonce.copyOfRange(0, 16))
        try {
            val tail = nonce.copyOfRange(16, 24)
            val prefixStream = salsa20Xor(subkey, tail, ByteArray(32), 0)
            val expected = poly1305(prefixStream, ct)
            require(MessageDigest.isEqual(supplied, expected)) { "XSalsa20-Poly1305 authentication failed" }
            val stream = salsa20Xor(subkey, tail, ByteArray(32 + ct.size), 0)
            return ByteArray(ct.size) { i -> (ct[i].toInt() xor stream[32 + i].toInt()).toByte() }
        } finally {
            subkey.fill(0)
        }
    }

    private fun hSalsa20(key: ByteArray, nonce: ByteArray): ByteArray {
        val k = leWords(key); val n = leWords(nonce)
        val input = IntArray(16)
        input[0] = SIGMA[0]; input[5] = SIGMA[1]; input[10] = SIGMA[2]; input[15] = SIGMA[3]
        input[1] = k[0]; input[2] = k[1]; input[3] = k[2]; input[4] = k[3]
        input[11] = k[4]; input[12] = k[5]; input[13] = k[6]; input[14] = k[7]
        input[6] = n[0]; input[7] = n[1]; input[8] = n[2]; input[9] = n[3]
        val x = salsaRounds(input)
        return wordsToBytes(intArrayOf(x[0], x[5], x[10], x[15], x[6], x[7], x[8], x[9]))
    }

    private fun salsa20Xor(key: ByteArray, nonce8: ByteArray, input: ByteArray, initialCounter: Int): ByteArray {
        val keyWords = leWords(key); val nonceWords = leWords(nonce8)
        val out = ByteArray(input.size)
        var counter = initialCounter; var off = 0
        while (off < input.size) {
            val state = IntArray(16)
            state[0] = SIGMA[0]; state[5] = SIGMA[1]; state[10] = SIGMA[2]; state[15] = SIGMA[3]
            state[1] = keyWords[0]; state[2] = keyWords[1]; state[3] = keyWords[2]; state[4] = keyWords[3]
            state[11] = keyWords[4]; state[12] = keyWords[5]; state[13] = keyWords[6]; state[14] = keyWords[7]
            state[6] = nonceWords[0]; state[7] = nonceWords[1]; state[8] = counter; state[9] = 0
            val work = salsaRounds(state)
            val block = wordsToBytes(IntArray(16) { work[it] + state[it] })
            val n = minOf(64, input.size - off)
            for (i in 0 until n) out[off + i] = (input[off + i].toInt() xor block[i].toInt()).toByte()
            off += n; counter++
        }
        return out
    }

    private fun salsaRounds(input: IntArray): IntArray {
        val x = input.copyOf()
        repeat(10) {
            x[4] = x[4] xor Integer.rotateLeft(x[0] + x[12], 7); x[8] = x[8] xor Integer.rotateLeft(x[4] + x[0], 9); x[12] = x[12] xor Integer.rotateLeft(x[8] + x[4], 13); x[0] = x[0] xor Integer.rotateLeft(x[12] + x[8], 18)
            x[9] = x[9] xor Integer.rotateLeft(x[5] + x[1], 7); x[13] = x[13] xor Integer.rotateLeft(x[9] + x[5], 9); x[1] = x[1] xor Integer.rotateLeft(x[13] + x[9], 13); x[5] = x[5] xor Integer.rotateLeft(x[1] + x[13], 18)
            x[14] = x[14] xor Integer.rotateLeft(x[10] + x[6], 7); x[2] = x[2] xor Integer.rotateLeft(x[14] + x[10], 9); x[6] = x[6] xor Integer.rotateLeft(x[2] + x[14], 13); x[10] = x[10] xor Integer.rotateLeft(x[6] + x[2], 18)
            x[3] = x[3] xor Integer.rotateLeft(x[15] + x[11], 7); x[7] = x[7] xor Integer.rotateLeft(x[3] + x[15], 9); x[11] = x[11] xor Integer.rotateLeft(x[7] + x[3], 13); x[15] = x[15] xor Integer.rotateLeft(x[11] + x[7], 18)
            x[1] = x[1] xor Integer.rotateLeft(x[0] + x[3], 7); x[2] = x[2] xor Integer.rotateLeft(x[1] + x[0], 9); x[3] = x[3] xor Integer.rotateLeft(x[2] + x[1], 13); x[0] = x[0] xor Integer.rotateLeft(x[3] + x[2], 18)
            x[6] = x[6] xor Integer.rotateLeft(x[5] + x[4], 7); x[7] = x[7] xor Integer.rotateLeft(x[6] + x[5], 9); x[4] = x[4] xor Integer.rotateLeft(x[7] + x[6], 13); x[5] = x[5] xor Integer.rotateLeft(x[4] + x[7], 18)
            x[11] = x[11] xor Integer.rotateLeft(x[10] + x[9], 7); x[8] = x[8] xor Integer.rotateLeft(x[11] + x[10], 9); x[9] = x[9] xor Integer.rotateLeft(x[8] + x[11], 13); x[10] = x[10] xor Integer.rotateLeft(x[9] + x[8], 18)
            x[12] = x[12] xor Integer.rotateLeft(x[15] + x[14], 7); x[13] = x[13] xor Integer.rotateLeft(x[12] + x[15], 9); x[14] = x[14] xor Integer.rotateLeft(x[13] + x[12], 13); x[15] = x[15] xor Integer.rotateLeft(x[14] + x[13], 18)
        }
        return x
    }

    private fun poly1305(key: ByteArray, data: ByteArray): ByteArray {
        val rBytes = key.copyOfRange(0, 16)
        rBytes[3] = (rBytes[3].toInt() and 15).toByte(); rBytes[7] = (rBytes[7].toInt() and 15).toByte(); rBytes[11] = (rBytes[11].toInt() and 15).toByte(); rBytes[15] = (rBytes[15].toInt() and 15).toByte()
        rBytes[4] = (rBytes[4].toInt() and 252).toByte(); rBytes[8] = (rBytes[8].toInt() and 252).toByte(); rBytes[12] = (rBytes[12].toInt() and 252).toByte()
        val r = littleInteger(rBytes); val s = littleInteger(key.copyOfRange(16, 32))
        val prime = BigInteger.ONE.shiftLeft(130).subtract(BigInteger.valueOf(5))
        var acc = BigInteger.ZERO; var off = 0
        while (off < data.size) {
            val n = minOf(16, data.size - off)
            val block = littleInteger(data.copyOfRange(off, off + n)).add(BigInteger.ONE.shiftLeft(n * 8))
            acc = acc.add(block).multiply(r).mod(prime)
            off += 16
        }
        var tag = acc.add(s)
        return ByteArray(16) { (tag.and(BigInteger.valueOf(255)).toInt().toByte()).also { tag = tag.shiftRight(8) } }
    }

    private fun littleInteger(bytes: ByteArray): BigInteger {
        var out = BigInteger.ZERO
        for (i in bytes.indices.reversed()) out = out.shiftLeft(8).add(BigInteger.valueOf(bytes[i].toLong() and 0xff))
        return out
    }

    private fun leWords(bytes: ByteArray): IntArray = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).let { bb -> IntArray(bytes.size / 4) { bb.getInt(it * 4) } }
    private fun wordsToBytes(words: IntArray): ByteArray = ByteArray(words.size * 4).also { out ->
        val bb = ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN); words.forEachIndexed { index, value -> bb.putInt(index * 4, value) }
    }

    // ---- AEGIS ----
    private fun aegis256Mask(s: Array<ByteArray>): ByteArray = xor16(xor16(xor16(s[1], s[4]), s[5]), and16(s[2], s[3]))
    private fun aegis256Update(s: Array<ByteArray>, m: ByteArray) {
        val next = arrayOf(
            aesRound(s[5], xor16(s[0], m)), aesRound(s[0], s[1]), aesRound(s[1], s[2]),
            aesRound(s[2], s[3]), aesRound(s[3], s[4]), aesRound(s[4], s[5]),
        )
        for (i in s.indices) s[i] = next[i]
    }
    private fun aegis256Finalize(s: Array<ByteArray>, adBits: Long, msgBits: Long): ByteArray {
        val lengths = ByteArray(16); ByteBuffer.wrap(lengths).order(ByteOrder.LITTLE_ENDIAN).putLong(0, adBits).putLong(8, msgBits)
        val t = xor16(s[3], lengths); repeat(7) { aegis256Update(s, t) }
        return xor16(xor16(s[0], s[1]), s[2]) + xor16(xor16(s[3], s[4]), s[5])
    }
    private fun aegis128Masks(s: Array<ByteArray>): Pair<ByteArray, ByteArray> =
        xor16(xor16(s[1], s[6]), and16(s[2], s[3])) to xor16(xor16(s[2], s[5]), and16(s[6], s[7]))
    private fun aegis128Update(s: Array<ByteArray>, m0: ByteArray, m1: ByteArray) {
        val next = arrayOf(
            aesRound(s[7], xor16(s[0], m0)), aesRound(s[0], s[1]), aesRound(s[1], s[2]), aesRound(s[2], s[3]),
            aesRound(s[3], xor16(s[4], m1)), aesRound(s[4], s[5]), aesRound(s[5], s[6]), aesRound(s[6], s[7]),
        )
        for (i in s.indices) s[i] = next[i]
    }
    private fun aegis128Finalize(s: Array<ByteArray>, adBits: Long, msgBits: Long): ByteArray {
        val lengths = ByteArray(16); ByteBuffer.wrap(lengths).order(ByteOrder.LITTLE_ENDIAN).putLong(0, adBits).putLong(8, msgBits)
        val t = xor16(s[2], lengths); repeat(7) { aegis128Update(s, t, t) }
        var left = ByteArray(16); var right = ByteArray(16)
        for (i in 0 until 4) { left = xor16(left, s[i]); right = xor16(right, s[i + 4]) }
        return left + right
    }

    private fun aesRound(input: ByteArray, roundKey: ByteArray): ByteArray {
        val state = ByteArray(16)
        // ShiftRows(SubBytes(input)); AES state is column-major.
        for (r in 0 until 4) for (c in 0 until 4) {
            state[r + 4 * c] = AES_SBOX[input[r + 4 * ((c + r) and 3)].toInt() and 0xff]
        }
        val mixed = ByteArray(16)
        for (c in 0 until 4) {
            val o = c * 4
            val a0 = state[o].toInt() and 0xff; val a1 = state[o + 1].toInt() and 0xff
            val a2 = state[o + 2].toInt() and 0xff; val a3 = state[o + 3].toInt() and 0xff
            mixed[o] = (mul2(a0) xor mul3(a1) xor a2 xor a3).toByte()
            mixed[o + 1] = (a0 xor mul2(a1) xor mul3(a2) xor a3).toByte()
            mixed[o + 2] = (a0 xor a1 xor mul2(a2) xor mul3(a3)).toByte()
            mixed[o + 3] = (mul3(a0) xor a1 xor a2 xor mul2(a3)).toByte()
        }
        for (i in 0 until 16) mixed[i] = (mixed[i].toInt() xor roundKey[i].toInt()).toByte()
        return mixed
    }
    private fun mul2(x: Int): Int = ((x shl 1) xor if ((x and 0x80) != 0) 0x11b else 0) and 0xff
    private fun mul3(x: Int): Int = mul2(x) xor x
    private fun xor16(a: ByteArray, b: ByteArray): ByteArray = ByteArray(16) { i -> (a[i].toInt() xor b[i].toInt()).toByte() }
    private fun and16(a: ByteArray, b: ByteArray): ByteArray = ByteArray(16) { i -> (a[i].toInt() and b[i].toInt()).toByte() }

    private fun aesEcb(key: ByteArray, block: ByteArray): ByteArray = Cipher.getInstance("AES/ECB/NoPadding").run {
        init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES")); doFinal(block)
    }

    private val SIGMA = intArrayOf(0x61707865, 0x3320646e, 0x79622d32, 0x6b206574)
    private val AEGIS_C0 = byteArrayOf(0x00, 0x01, 0x01, 0x02, 0x03, 0x05, 0x08, 0x0d, 0x15, 0x22, 0x37, 0x59, 0x90.toByte(), 0xe9.toByte(), 0x79, 0x62)
    private val AEGIS_C1 = byteArrayOf(0xdb.toByte(), 0x3d, 0x18, 0x55, 0x6d, 0xc2.toByte(), 0x2f, 0xf1.toByte(), 0x20, 0x11, 0x31, 0x42, 0x73, 0xb5.toByte(), 0x28, 0xdd.toByte())
    private val AES_SBOX = intArrayOf(
        0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
        0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
        0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
        0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
        0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
        0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
        0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
        0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
        0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
        0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
        0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
        0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
        0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
        0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
        0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
        0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
    ).map(Int::toByte).toByteArray()
}
