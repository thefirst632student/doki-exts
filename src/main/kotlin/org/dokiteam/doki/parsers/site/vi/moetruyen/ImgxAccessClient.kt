package org.dokiteam.doki.parsers.site.vi.moetruyen

import okhttp3.Headers
import okhttp3.HttpUrl.Companion.toHttpUrl
import org.dokiteam.doki.parsers.network.WebClient
import org.dokiteam.doki.parsers.util.parseJson
import org.json.JSONArray
import org.json.JSONObject
import org.jsoup.nodes.Document
import java.net.URLDecoder
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

internal data class ReaderMediaEntry(
    val pageIndex: Int,
    val storageKey: String,
    val downloadUrl: String,
)

internal data class SealedChannel(
    val version: String,
    val publicKey: String,
    val iv: String,
    val ciphertext: String,
)

internal data class ChannelKeys(
    val version: String,
    val iv: String,
    val ciphertext: String,
)

internal data class ImgxGrant(
    val version: Int?,
    val algorithm: String?,
    val imageId: String?,
    val issuedAt: Long?,
    val expiresAt: Long?,
    val nonce: String?,
    val keyNonce: String?,
    val signature: String?,
    val wrappedDecodeKey: String?,
    val wrappedContentKey: String?,
    val wrappedV4Key: String?,
    val decodeKey: String?,
    val channelKeys: ChannelKeys?,
)

internal data class ImgxPageAccess(
    val pageIndex: Int,
    val storageKey: String,
    val downloadUrl: String,
    val grant: ImgxGrant?,
)

internal data class ReaderCapability(
    val readerInstanceId: String,
    val chapterId: Long,
    val secret: String,
)

private data class ReaderBootstrapConfig(
    val requestPath: String,
    val chapterId: Long,
    val bootstrapUrl: String,
    val initialIndexes: List<Int>,
)

internal class ImgxAccessClient(
    private val webClient: WebClient,
    private val domain: String,
    private val chapterUrl: String,
    private val document: Document,
    private val requestHeaders: Headers,
) {
    private val keyPair = ImgxCrypto.generateEcdhP256()
    private var sequence = 0L
    private var bootstrapServerTime = 0L
    private var bootstrapStartedNanos = 0L

    suspend fun fetchPages(media: List<ReaderMediaEntry>, totalPages: Int = 0): List<ImgxPageAccess> {
        val config = parseBootstrapConfig(document)
        val pageIndexes = readerPageOrder(document).ifEmpty {
            if (media.isNotEmpty()) media.map { it.pageIndex } else (0 until totalPages).toList()
        }
        if (config.bootstrapUrl.isBlank()) {
            throw IllegalStateException(
                "IMGX document capability required (path=${config.requestPath}, chapterId=${config.chapterId}, pages=${pageIndexes.size})",
            )
        }

        val bootstrapProof = ImgxCrypto.base64UrlEncode(ImgxCrypto.randomBytes(32))
        val bootstrapBody = JSONObject()
            .put("readerPublicKey", keyPair.publicKey)
            .put("bootstrapProof", bootstrapProof)
            .put("initialPageIndexes", JSONArray(config.initialIndexes))
        val bootstrap = webClient.httpPost(
            absolute(config.bootstrapUrl).toHttpUrl(),
            bootstrapBody,
            jsonHeaders,
        ).parseJson()

        require(bootstrap.optBoolean("ok")) {
            "IMGX bootstrap failed: ${bootstrap.optNullableString("code") ?: "unknown"}"
        }
        val sealedCapability = bootstrap.optJSONObject("sealedCapability")?.toSealedChannel()
            ?: error("IMGX bootstrap did not return a capability")
        val capability = ImgxCrypto.openSealedCapability(keyPair, sealedCapability, bootstrapProof)
        val readerInstanceId = bootstrap.optNullableString("readerInstanceId")
        require(capability.readerInstanceId == readerInstanceId) { "IMGX reader instance mismatch" }
        require(capability.chapterId == config.chapterId) { "IMGX chapter mismatch" }

        val serverTime = bootstrap.optLong("serverTime")
        require(serverTime > 0L) { "IMGX bootstrap did not return server time" }
        bootstrapServerTime = serverTime
        bootstrapStartedNanos = System.nanoTime()
        val maxWindow = bootstrap.optInt("maxWindow", MAX_PAGES_PER_REQUEST)
        require(maxWindow in 1..MAX_PAGES_PER_REQUEST) {
            "IMGX maxWindow invalid: $maxWindow"
        }

        val initialPages = bootstrap.optJSONObject("sealedInitialPages")
            ?.toSealedChannel()
            ?.let { ImgxCrypto.openSealedPages(keyPair, it, bootstrapProof) }
            .orEmpty()
        val initialPageIndexes = initialPages.mapTo(hashSetOf()) { it.pageIndex }
        val remainingIndexes = pageIndexes.filterNot { it in initialPageIndexes }
        val batches = remainingIndexes.chunked(maxWindow)
        val loadedPages = buildList {
            batches.forEach { indexes ->
                sequence += 1
                val issuedAt = currentServerTime()
                val material = buildProofMaterial(
                    readerInstanceId = capability.readerInstanceId,
                    chapterId = config.chapterId,
                    requestPath = config.requestPath,
                    pageIndexes = indexes,
                    issuedAt = issuedAt,
                    sequence = sequence,
                    publicKeyHash = ImgxCrypto.publicKeyHash(keyPair.publicKey),
                )
                val signature = ImgxCrypto.base64UrlEncode(
                    hmacSha256(material, ImgxCrypto.base64UrlDecode(capability.secret)),
                )
                val proof = JSONObject()
                    .put("version", PROOF_VERSION)
                    .put("readerInstanceId", capability.readerInstanceId)
                    .put("issuedAt", issuedAt)
                    .put("sequence", sequence)
                    .put("proof", signature)
                val request = JSONObject()
                    .put("pageIndexes", JSONArray(indexes))
                    .put("pageAccessProof", proof)
                    .put("readerPublicKey", keyPair.publicKey)
                val response = webClient.httpPost(
                    absolute(config.requestPath).toHttpUrl(),
                    request,
                    jsonHeaders,
                ).parseJson()
                require(response.optBoolean("ok")) {
                    "IMGX page access failed: ${response.optNullableString("code") ?: "unknown"}"
                }
                val sealedPages = response.optJSONObject("sealedPages")?.toSealedChannel()
                    ?: error("IMGX page access returned no sealed pages")
                addAll(ImgxCrypto.openSealedPages(keyPair, sealedPages, signature))
            }
        }

        validateReaderState(
            allIndexes = pageIndexes,
            requestedInitialIndexes = config.initialIndexes,
            initialPages = initialPages,
            loadedPages = loadedPages,
            maxWindow = maxWindow,
            batches = batches,
        )

        val pagesByIndex = (initialPages + loadedPages).associateBy { it.pageIndex }
        // The document maps visible pages to IMGX indexes and the mapping can be shuffled.
        // Preserve that order instead of sorting by the encrypted page index.
        return pageIndexes.map { index ->
            requireNotNull(pagesByIndex[index]) { "IMGX page missing after validation: $index" }
        }
    }

    private fun validateReaderState(
        allIndexes: List<Int>,
        requestedInitialIndexes: List<Int>,
        initialPages: List<ImgxPageAccess>,
        loadedPages: List<ImgxPageAccess>,
        maxWindow: Int,
        batches: List<List<Int>>,
    ) {
        require(allIndexes.distinct().size == allIndexes.size) {
            "IMGX duplicate page indexes: $allIndexes"
        }
        require(requestedInitialIndexes.distinct().size == requestedInitialIndexes.size) {
            "IMGX duplicate initial indexes: $requestedInitialIndexes"
        }

        val allIndexSet = allIndexes.toSet()
        val invalidInitial = requestedInitialIndexes.filterNot { it in allIndexSet }
        require(invalidInitial.isEmpty()) {
            "IMGX invalid initial indexes: $invalidInitial"
        }

        val initialDecodedIndexes = initialPages.map { it.pageIndex }
        val requestedInitialSet = requestedInitialIndexes.toSet()
        val initialDecodedSet = initialDecodedIndexes.toSet()
        val missingInitial = requestedInitialIndexes.filterNot { it in initialDecodedSet }
        val unexpectedInitial = initialDecodedIndexes.filterNot { it in requestedInitialSet }.distinct()
        require(missingInitial.isEmpty() && unexpectedInitial.isEmpty()) {
            "IMGX initial page mismatch: missing=$missingInitial, unexpected=$unexpectedInitial"
        }

        val expectedRemaining = allIndexes.filterNot { it in requestedInitialSet }
        require(batches.flatten() == expectedRemaining) {
            "IMGX page batch/index mismatch"
        }
        require(batches.all { it.isNotEmpty() && it.size <= maxWindow }) {
            "IMGX invalid page batch"
        }

        val decodedIndexes = (initialPages + loadedPages).map { it.pageIndex }
        val duplicateDecoded = decodedIndexes
            .groupingBy { it }
            .eachCount()
            .filterValues { it > 1 }
            .keys
        require(duplicateDecoded.isEmpty()) {
            "IMGX duplicate decoded pages: $duplicateDecoded"
        }

        val decodedSet = decodedIndexes.toSet()
        val missing = allIndexes.filterNot { it in decodedSet }
        val unexpected = decodedIndexes.filterNot { it in allIndexSet }.distinct()
        require(missing.isEmpty()) { "IMGX missing pages: $missing" }
        require(unexpected.isEmpty()) { "IMGX unexpected pages: $unexpected" }
        require(decodedIndexes.size == allIndexes.size) {
            "IMGX page count mismatch: expected=${allIndexes.size}, actual=${decodedIndexes.size}"
        }
    }

    private fun currentServerTime(): Long {
        val elapsedMs = if (bootstrapStartedNanos == 0L) 0L else
            (System.nanoTime() - bootstrapStartedNanos).coerceAtLeast(0L) / 1_000_000L
        return bootstrapServerTime + elapsedMs
    }

    private fun absolute(path: String): String = when {
        path.startsWith("http://") || path.startsWith("https://") -> path
        path.startsWith('/') -> "https://$domain$path"
        else -> "https://$domain/$path"
    }

    private val workerReferer: String by lazy {
        val workerPath = workerUrlRegex.find(document.html())?.groupValues?.get(1)
        workerPath?.let(::absolute) ?: chapterUrl
    }

    private val jsonHeaders: Headers by lazy {
        requestHeaders.newBuilder()
            .set("Accept", "application/json")
            .set("Referer", workerReferer)
            // The worker fetch in the HAR uses the browser's normal transparent compression.
            .removeAll("Accept-Encoding")
            .removeAll("X-Requested-With")
            .build()
    }

    companion object {
        private const val PROOF_VERSION = "imgx-page-access-proof-v3"
        private const val MAX_PAGES_PER_REQUEST = 10
        private val requestPathRegex = Regex("""requestPath:\s*"([^"]+)"""")
        private val chapterIdRegex = Regex("""chapterId:\s*(\d+)""")
        private val bootstrapUrlRegex = Regex("""bootstrapUrl:\s*"([^"]*)"""")
        private val initialIndexesRegex = Regex("""initialIndexes:\s*\[([^\]]*)]""")
        private val scriptMediaRegex = Regex("""media:\s*(\[[\s\S]*?])\s*,\s*\n\s*connection:""")
        private val workerUrlRegex = Regex("""(/imgx-worker\.js\?[^\"'`\s)]+)""")

        fun hasBootstrapCapability(document: Document): Boolean {
            val allText = document.select("script").joinToString("\n") { it.data() } + "\n" + document.html()
            return bootstrapUrlRegex.find(allText)?.groupValues?.get(1)?.isNotBlank() == true
        }

        private fun readerPageOrder(document: Document): List<Int> =
            document.select("[data-imgx-page-index]")
                .mapNotNull { it.attr("data-imgx-page-index").toIntOrNull() }

        fun encryptedMedia(document: Document): List<ReaderMediaEntry> {
            val root = document.selectFirst("[data-reader-lazy-pages]")
            val encoded = root?.attr("data-reader-imgx-media").orEmpty()
            val decoded = if (encoded.isBlank()) {
                scriptMediaRegex.find(document.html())?.groupValues?.get(1).orEmpty()
            } else {
                runCatching { URLDecoder.decode(encoded, Charsets.UTF_8.name()) }.getOrDefault(encoded)
            }
            if (decoded.isBlank()) return emptyList()
            val array = runCatching { JSONArray(decoded) }.getOrNull() ?: return emptyList()
            return buildList {
                for (i in 0 until array.length()) {
                    val item = array.optJSONObject(i) ?: continue
                    val pageIndex = item.optInt("pageIndex", -1)
                    val storageKey = item.optString("storageKey")
                    val downloadUrl = item.optString("downloadUrl")
                    if (
                        pageIndex >= 0 && storageKey.isNotBlank() && downloadUrl.isNotBlank() &&
                        !downloadUrl.startsWith("data:")
                    ) {
                        add(ReaderMediaEntry(pageIndex, storageKey, downloadUrl))
                    }
                }
            }
        }

        private fun parseBootstrapConfig(document: Document): ReaderBootstrapConfig {
            val allText = document.select("script").joinToString("\n") { it.data() } + "\n" + document.html()
            val requestPath = requestPathRegex.find(allText)?.groupValues?.get(1)
            val chapterId = chapterIdRegex.find(allText)?.groupValues?.get(1)?.toLongOrNull()
            val bootstrapUrl = bootstrapUrlRegex.find(allText)?.groupValues?.get(1).orEmpty()
            val initialIndexes = initialIndexesRegex.find(allText)?.groupValues?.get(1)
                ?.split(',')
                ?.mapNotNull { it.trim().takeIf(String::isNotBlank)?.toIntOrNull() }
                .orEmpty()
            if (requestPath != null && chapterId != null) {
                return ReaderBootstrapConfig(requestPath, chapterId, bootstrapUrl, initialIndexes)
            }

            val root = document.selectFirst("[data-reader-lazy-pages]")
                ?: error("IMGX reader metadata missing")
            val accessUrl = root.attr("data-reader-imgx-access-url")
            require(accessUrl.isNotBlank()) { "IMGX access URL missing" }
            val attrChapterId = root.attr("data-reader-view-track-token").substringBefore('.').toLongOrNull()
                ?: chapterId
                ?: error("IMGX chapter id missing")
            val totalPages = root.attr("data-reader-total-pages").toIntOrNull() ?: 0
            return ReaderBootstrapConfig(
                requestPath = accessUrl,
                chapterId = attrChapterId,
                bootstrapUrl = bootstrapUrl,
                initialIndexes = if (totalPages > 0) listOf(totalPages - 1) else emptyList(),
            )
        }

        private fun buildProofMaterial(
            readerInstanceId: String,
            chapterId: Long,
            requestPath: String,
            pageIndexes: List<Int>,
            issuedAt: Long,
            sequence: Long,
            publicKeyHash: String,
        ): ByteArray {
            val indexes = pageIndexes.joinToString(",", prefix = "[", postfix = "]")
            return """["$PROOF_VERSION","$readerInstanceId",$chapterId,"$requestPath","",$indexes,$issuedAt,$sequence,"$publicKeyHash"]"""
                .encodeToByteArray()
        }

        private fun hmacSha256(message: ByteArray, key: ByteArray): ByteArray =
            Mac.getInstance("HmacSHA256").run {
                init(SecretKeySpec(key, "HmacSHA256"))
                doFinal(message)
            }
    }
}

private fun JSONObject.toSealedChannel(): SealedChannel = SealedChannel(
    version = getString("version"),
    publicKey = getString("publicKey"),
    iv = getString("iv"),
    ciphertext = getString("ciphertext"),
)

internal fun JSONObject.toImgxGrant(): ImgxGrant = ImgxGrant(
    version = optNullableInt("version"),
    algorithm = optNullableString("algorithm"),
    imageId = optNullableString("imageId"),
    issuedAt = optNullableLong("issuedAt"),
    expiresAt = optNullableLong("expiresAt"),
    nonce = optNullableString("nonce"),
    keyNonce = optNullableString("keyNonce"),
    signature = optNullableString("signature"),
    wrappedDecodeKey = optNullableString("wrappedDecodeKey"),
    wrappedContentKey = optNullableString("wrappedContentKey"),
    wrappedV4Key = optNullableString("wrappedV4Key"),
    decodeKey = optNullableString("decodeKey"),
    channelKeys = optJSONObject("channelKeys")?.let {
        ChannelKeys(it.getString("version"), it.getString("iv"), it.getString("ciphertext"))
    },
)

private fun JSONObject.optNullableString(key: String): String? =
    if (has(key) && !isNull(key)) optString(key).takeIf(String::isNotBlank) else null

private fun JSONObject.optNullableInt(key: String): Int? =
    if (has(key) && !isNull(key)) optInt(key) else null

private fun JSONObject.optNullableLong(key: String): Long? =
    if (has(key) && !isNull(key)) optLong(key) else null
