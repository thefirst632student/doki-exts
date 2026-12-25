package org.dokiteam.doki.parsers.site.vi

import okhttp3.Headers
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.Interceptor
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.dokiteam.doki.parsers.MangaLoaderContext
import org.dokiteam.doki.parsers.MangaSourceParser
import org.dokiteam.doki.parsers.config.ConfigKey
import org.dokiteam.doki.parsers.core.PagedMangaParser
import org.dokiteam.doki.parsers.model.*
import org.dokiteam.doki.parsers.network.OkHttpWebClient
import org.dokiteam.doki.parsers.network.UserAgents
import org.dokiteam.doki.parsers.network.WebClient
import org.dokiteam.doki.parsers.site.vi.moetruyen.ImgxAccessClient
import org.dokiteam.doki.parsers.site.vi.moetruyen.ImgxCrypto
import org.dokiteam.doki.parsers.site.vi.moetruyen.ImgxGrant
import org.dokiteam.doki.parsers.site.vi.moetruyen.MoeTruyenSessionCookieJar
import org.dokiteam.doki.parsers.util.*
import org.jsoup.nodes.Document
import org.jsoup.nodes.Element
import java.text.SimpleDateFormat
import java.util.Collections
import java.util.EnumSet
import java.util.LinkedHashMap
import java.util.Locale
import java.util.TimeZone
import kotlin.time.Duration.Companion.seconds

private const val PAGE_SIZE = 24
private const val IMGX_LOCAL_MARKER = "__doki_imgx"

@MangaSourceParser("MOETRUYEN", "MoeTruyen", "vi")
internal class MoeTruyenParser(context: MangaLoaderContext) :
    PagedMangaParser(context, MangaParserSource.MOETRUYEN, PAGE_SIZE) {

    override val configKeyDomain: ConfigKey.Domain = ConfigKey.Domain(
        "moetruyen.net",
        "truyen.moe",
    )

    override val userAgentKey: ConfigKey.UserAgent = ConfigKey.UserAgent(UserAgents.CHROME_DESKTOP)

    override fun onCreateConfig(keys: MutableCollection<ConfigKey<*>>) {
        super.onCreateConfig(keys)
        keys.add(userAgentKey)
    }

    override val webClient: WebClient by lazy {
        val client = context.httpClient.newBuilder()
            // The Android host CookieJar can delay WebView cookie writes. Keep
            // chapter response cookies available immediately for IMGX POSTs.
            .cookieJar(MoeTruyenSessionCookieJar(context.httpClient.cookieJar))
            .rateLimit(3, 1.seconds)
            .build()
        OkHttpWebClient(client, source)
    }

    override val availableSortOrders: Set<SortOrder>
        get() = EnumSet.of(SortOrder.UPDATED, SortOrder.POPULARITY)

    override val defaultSortOrder: SortOrder
        get() = SortOrder.UPDATED

    override val filterCapabilities: MangaListFilterCapabilities
        get() = MangaListFilterCapabilities(
            isSearchSupported = true,
            isMultipleTagsSupported = true,
            isTagsExclusionSupported = true,
            isSearchWithFiltersSupported = true,
        )

    override fun getRequestHeaders(): Headers = super.getRequestHeaders().newBuilder()
        .set("Accept-Encoding", "identity")
        .build()

    private fun getDocumentHeaders(
        referer: String = "https://$domain/",
        transparentCompression: Boolean = false,
    ): Headers = getRequestHeaders().newBuilder()
        .set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8")
        .set("Accept-Language", "en-US,en;q=0.9")
        .set("Cache-Control", "no-cache")
        .set("Pragma", "no-cache")
        .set("Referer", referer)
        .set("Sec-Fetch-Dest", "document")
        .set("Sec-Fetch-Mode", "navigate")
        .set("Sec-Fetch-Site", "same-origin")
        .set("Sec-Fetch-User", "?1")
        .set("Upgrade-Insecure-Requests", "1")
        .apply {
            // Bfang historically needed identity, while the captured browser navigation
            // receives a reader-instance token with normal transparent compression.
            // The reader path retries with this header removed if identity is withheld.
            if (transparentCompression) removeAll("Accept-Encoding")
        }
        .build()

    override suspend fun getListPage(page: Int, order: SortOrder, filter: MangaListFilter): List<Manga> {
        val url = urlBuilder().apply {
            addPathSegment("manga")
            addQueryParameter("page", page.toString())
            if (!filter.query.isNullOrBlank()) addQueryParameter("q", filter.query)
            if (order == SortOrder.POPULARITY) addQueryParameter("sort", "views_desc")
            filter.tags.forEach { addQueryParameter("include", it.key) }
            filter.tagsExclude.forEach { addQueryParameter("exclude", it.key) }
        }.build()
        return parseMangaList(webClient.httpGet(url, getDocumentHeaders()).parseHtml())
    }

    override suspend fun getDetails(manga: Manga): Manga {
        val document = webClient.httpGet(manga.url.toAbsoluteUrl(domain), getDocumentHeaders()).parseHtml()
        val chapters = fetchChapterList(document)
        val title = document.selectFirst("h1.manga-detail-title")?.text()?.takeIf(String::isNotBlank) ?: manga.title
        val authors = document.select("p.manga-detail-meta-line")
            .firstOrNull { line ->
                line.selectFirst(".manga-detail-meta-label")?.text()?.contains("Tác giả") == true
            }
            ?.select("a.inline-link")
            ?.mapTo(linkedSetOf()) { it.text() }
            .orEmpty()
        val tags = document.select(".manga-detail-genre-chips a.chip")
            .mapTo(linkedSetOf()) { element ->
                val key = element.attr("data-genre").takeIf { it.isNotBlank() }
                    ?: element.attr("href").substringAfter("genre=", "").substringBefore('&').takeIf { it.isNotBlank() }
                    ?: element.text().lowercase(Locale.ROOT)
                MangaTag(element.text(), key, source)
            }
        val altTitles = document.selectFirst(".manga-detail-meta-line--names .manga-detail-meta-value")
            ?.text()
            ?.split('•')
            ?.map(String::trim)
            ?.filter(String::isNotBlank)
            ?.toSet()
            .orEmpty()
        val description = (document.selectFirst("[data-description-content]")
            ?: document.selectFirst(".manga-description__text"))
            ?.html()
            ?.takeIf(String::isNotBlank)
        val cover = document.selectFirst(".detail-cover img")?.let(::imageUrl)
        val rawRating = document.selectFirst(".story-rating-link b")?.text()?.toFloatOrNull()
        val rating = when {
            rawRating == null || rawRating <= 0f -> manga.rating
            rawRating <= 5f -> (rawRating / 5f).coerceIn(0f, 1f)
            rawRating <= 10f -> (rawRating / 10f).coerceIn(0f, 1f)
            else -> manga.rating
        }

        return manga.copy(
            title = title,
            altTitles = altTitles,
            rating = rating,
            coverUrl = cover ?: manga.coverUrl,
            largeCoverUrl = cover ?: manga.largeCoverUrl,
            tags = tags,
            state = parseState(document.selectFirst(".manga-status-pill")?.text()),
            authors = authors,
            description = description,
            chapters = chapters,
        )
    }

    override suspend fun getPages(chapter: MangaChapter): List<MangaPage> {
        // MoeTruyen chapter routes are not slash-terminated.
        // Normalize the fetch URL without changing persisted chapter metadata.
        val chapterUrl = chapter.url.toAbsoluteUrl(domain).removeSuffix("/")
        val chapterReferer = chapterUrl.substringBefore("/chapters/").takeIf { it != chapterUrl }
            ?: "https://$domain/"
        var document = webClient.httpGet(chapterUrl, getDocumentHeaders(chapterReferer)).parseHtml()
        if (
            document.selectFirst("[data-reader-imgx-access-url]") != null &&
            !ImgxAccessClient.hasBootstrapCapability(document)
        ) {
            val retry = webClient.httpGet(
                chapterUrl,
                getDocumentHeaders(chapterReferer, transparentCompression = true),
            ).parseHtml()
            if (ImgxAccessClient.hasBootstrapCapability(retry)) {
                document = retry
            }
        }
        if (isCommentLocked(document)) {
            throw IllegalStateException(
                "Chương này yêu cầu bình luận ở chương trước trên website trước khi đọc.",
            )
        }

        val root = document.selectFirst("[data-reader-lazy-pages]")
        val encryptedMedia = ImgxAccessClient.encryptedMedia(document)
        val totalPages = root?.attr("data-reader-total-pages")?.toIntOrNull() ?: 0
        val accessUrl = root?.attr("data-reader-imgx-access-url").orEmpty()
        val plainUrls = plainPageUrls(document)
        val hasRealPlain = plainUrls.any(::isRealPageUrl)
        val shouldTryImgx = accessUrl.isNotBlank() && (
            encryptedMedia.isNotEmpty() || (!hasRealPlain && totalPages > 0)
            )

        if (shouldTryImgx) {
            try {
                val pages = ImgxAccessClient(webClient, domain, chapterUrl, document, getRequestHeaders())
                    .fetchPages(encryptedMedia, totalPages)
                require(pages.all { it.storageKey.isNotBlank() && it.downloadUrl.isNotBlank() }) {
                    "IMGX page metadata incomplete"
                }
                if (pages.isNotEmpty()) {
                    // fetchPages already follows the reader's display order (which can be shuffled).
                    return pages.map { page ->
                        val grant = page.grant
                            ?: throw IllegalStateException("IMGX grant missing page=${page.pageIndex + 1}")
                        val id = generateUid("${chapter.url}#imgx-${page.pageIndex}")
                        val localUrl = imgxPageUrl(page.downloadUrl, id.toString())
                        imgxGrants[imgxUrlKey(localUrl)] = grant to page.storageKey
                        MangaPage(
                            id = id,
                            url = localUrl,
                            preview = null,
                            source = source,
                        )
                    }
                }
            } catch (e: Exception) {
                if (!hasRealPlain) throw e
            }
        }

        return plainUrls.filter(::isRealPageUrl).distinct().mapIndexed { index, imageUrl ->
            MangaPage(
                id = generateUid("${chapter.url}#page-$index"),
                url = imageUrl,
                preview = null,
                source = source,
            )
        }
    }

    override suspend fun getFilterOptions(): MangaListFilterOptions {
        val document = webClient.httpGet("/manga".toAbsoluteUrl(domain), getDocumentHeaders()).parseHtml()
        val form = document.selectFirst("form[data-manga-catalog-form]") ?: return MangaListFilterOptions()
        val genres = form.select(".filter-option[data-genre]").mapNotNullTo(linkedSetOf()) { element ->
            val key = element.attr("data-genre").takeIf(String::isNotBlank) ?: return@mapNotNullTo null
            val name = element.selectFirst(".filter-name")?.text()?.takeIf(String::isNotBlank)
                ?: return@mapNotNullTo null
            MangaTag(name, key, source)
        }
        return MangaListFilterOptions(availableTags = genres)
    }

    override suspend fun getRelatedManga(seed: Manga): List<Manga> {
        val document = webClient.httpGet(seed.url.toAbsoluteUrl(domain), getDocumentHeaders()).parseHtml()
        return listOf("manga-related-author-title", "manga-related-similar-title")
            .flatMap { sectionId ->
                document.selectFirst("section[aria-labelledby=$sectionId]")
                    ?.select("article.manga-related-card")
                    ?.mapNotNull(::relatedMangaFromElement)
                    .orEmpty()
            }
            .distinctBy { it.url }
    }

    override fun intercept(chain: Interceptor.Chain): Response {
        val originalRequest = chain.request()
        // Doki's outer GZipInterceptor labels plain JSON POST bodies as gzip without
        // compressing them. Correct the header for MoeTruyen requests only.
        val request = if (
            originalRequest.method == "POST" &&
            originalRequest.body?.contentType()?.subtype == "json" &&
            originalRequest.header("Content-Encoding")?.equals("gzip", ignoreCase = true) == true
        ) {
            originalRequest.newBuilder().removeHeader("Content-Encoding").build()
        } else {
            originalRequest
        }
        val entry = imgxGrants[imgxUrlKey(request.url.toString())]
        if (entry == null) {
            // Never send our local marker to the image host if metadata is missing.
            check(request.url.queryParameter(IMGX_LOCAL_MARKER) == null) {
                "IMGX page metadata unavailable: ${request.url.host}${request.url.encodedPath}; " +
                    "check parser/interceptor lifecycle"
            }
            return chain.proceed(request)
        }
        val networkUrl = request.url.newBuilder()
            .removeAllQueryParameters(IMGX_LOCAL_MARKER)
            .build()
        val imageRequest = request.newBuilder()
            .url(networkUrl)
            .header("Referer", "https://$domain/")
            // Match the working probe: let OkHttp negotiate image compression.
            .removeHeader("Accept-Encoding")
            .build()
        val response = chain.proceed(imageRequest)
        val encrypted = response.body.bytes()
        if (!encrypted.hasImgxMagic()) {
            return response.newBuilder()
                .body(encrypted.toResponseBody(response.body.contentType()))
                .build()
        }
        val (grant, storageKey) = entry
        val decoded = ImgxCrypto.decodeProtectedPage(encrypted, grant, storageKey)
        return response.newBuilder()
            .body(decoded.toResponseBody("image/webp".toMediaType()))
            .build()
    }

    private fun parseMangaList(document: Document): List<Manga> =
        document.select("article.manga-card--list").mapNotNull(::mangaFromElement)

    private fun mangaFromElement(element: Element): Manga? {
        val link = element.selectFirst("a[href^=/manga/]") ?: return null
        val url = link.attr("href").substringBefore('#').takeIf(String::isNotBlank) ?: return null
        val titleElement = element.selectFirst("h3") ?: return null
        val titleAttr = titleElement.attr("title")
        val titleText = titleElement.text()
        val title = when {
            titleAttr.isNotBlank() -> titleAttr
            !titleText.endsWith("...") -> titleText
            else -> element.selectFirst("img")?.attr("alt")
                ?.removePrefix("Bìa ")
                ?.trim()
                ?.takeIf(String::isNotBlank)
                ?: titleText
        }
        if (title.isBlank()) return null
        val cover = element.selectFirst("img")?.let(::imageUrl)
        return Manga(
            id = generateUid(url),
            title = title,
            altTitles = emptySet(),
            url = url,
            publicUrl = url.toAbsoluteUrl(domain),
            rating = RATING_UNKNOWN,
            contentRating = null,
            coverUrl = cover,
            tags = emptySet(),
            state = null,
            authors = emptySet(),
            source = source,
        )
    }

    private suspend fun fetchChapterList(firstDocument: Document): List<MangaChapter> {
        val result = mutableListOf<MangaChapter>()
        val visited = mutableSetOf<String>()
        var document = firstDocument
        var pageUrl = firstDocument.location()
        while (visited.add(pageUrl)) {
            result += parseChapterList(document)
            val next = document.selectFirst(
                "nav[aria-label*='Phân trang chương'] a[aria-label='Trang chương sau']:not(.is-disabled)",
            )?.let { link ->
                if (link.attr("href") == "#") null else link.absUrl("href").takeIf(String::isNotBlank)
            }
            if (next == null || next in visited) break
            val referer = pageUrl
            pageUrl = next
            document = webClient.httpGet(next, getDocumentHeaders(referer)).parseHtml()
        }
        return result
    }

    private fun parseChapterList(document: Document): List<MangaChapter> =
        document.select("ul.chapter-list li.chapter a.chapter-link").mapNotNull { element ->
            val href = element.attr("href").takeIf(String::isNotBlank) ?: return@mapNotNull null
            val title = element.selectFirst(".chapter-num")?.text()?.takeIf(String::isNotBlank)
                ?: return@mapNotNull null
            val locked = element.selectFirst(".chapter-lock-icon") != null
            val time = element.selectFirst(".chapter-time")
            val relative = parseRelativeDate(time?.text())
            val absolute = time?.attr("title")
                ?.substringAfter("Cập nhật", "")
                ?.trim()
                ?.takeIf(String::isNotBlank)
            val date = relative.takeIf { it != 0L } ?: dateFormat.parseSafe(absolute)
            MangaChapter(
                id = generateUid(href),
                title = if (locked) "🔒 $title" else title,
                number = chapterNumberRegex.find(title)?.groupValues?.get(1)?.replace(',', '.')?.toFloatOrNull() ?: 0f,
                volume = 0,
                url = href,
                scanlator = null,
                uploadDate = date,
                branch = null,
                source = source,
            )
        }

    private fun relatedMangaFromElement(card: Element): Manga? {
        val link = card.selectFirst("a.manga-related-card__link[href^=/manga/]") ?: return null
        val url = link.attr("href").takeIf(String::isNotBlank) ?: return null
        val title = card.selectFirst("h3")?.text()?.takeIf(String::isNotBlank) ?: return null
        return Manga(
            id = generateUid(url),
            title = title,
            altTitles = emptySet(),
            url = url,
            publicUrl = url.toAbsoluteUrl(domain),
            rating = RATING_UNKNOWN,
            contentRating = null,
            coverUrl = card.selectFirst("img")?.let(::imageUrl),
            tags = emptySet(),
            state = null,
            authors = emptySet(),
            source = source,
        )
    }

    private fun imageUrl(element: Element): String? =
        element.absUrl("data-src").ifBlank { element.absUrl("src") }.takeIf(String::isNotBlank)

    private fun parseState(value: String?): MangaState? = when (value?.trim()) {
        "Còn tiếp" -> MangaState.ONGOING
        "Hoàn thành" -> MangaState.FINISHED
        "Tạm dừng" -> MangaState.PAUSED
        else -> null
    }

    private fun parseRelativeDate(value: String?): Long {
        if (value.isNullOrBlank()) return 0L
        val number = integerRegex.find(value)?.value?.toLongOrNull() ?: return 0L
        val millis = when {
            value.contains("giây") -> number * 1_000L
            value.contains("phút") -> number * 60_000L
            value.contains("giờ") -> number * 3_600_000L
            value.contains("ngày") -> number * 86_400_000L
            value.contains("tuần") -> number * 7L * 86_400_000L
            value.contains("tháng") -> number * 30L * 86_400_000L
            value.contains("năm") -> number * 365L * 86_400_000L
            else -> return 0L
        }
        return System.currentTimeMillis() - millis
    }

    private fun isCommentLocked(document: Document): Boolean {
        if (document.selectFirst("[data-reader-lazy-pages], img.page-media") != null) return false
        val text = document.body().text()
        return text.contains("Bạn phải bình luận") || text.contains("yêu cầu bình luận")
    }

    private fun plainPageUrls(document: Document): List<String> = document.select("img.page-media")
        .filterNot { element -> element.parents().any { it.tagName().equals("noscript", ignoreCase = true) } }
        .mapNotNull { imageUrl(it) }
        .filterNot { it.startsWith("data:") }

    private fun isRealPageUrl(url: String?): Boolean {
        if (url.isNullOrBlank() || url.startsWith("data:")) return false
        val path = url.substringBefore('?')
        return !path.endsWith("/0.js") && !path.endsWith("/0.js/")
    }

    private fun imgxPageUrl(url: String, marker: String): String = url.toHttpUrl().newBuilder()
        .setQueryParameter(IMGX_LOCAL_MARKER, marker)
        .build()
        .toString()

    private fun imgxUrlKey(url: String): String = url.toHttpUrl().toString()

    private fun ByteArray.hasImgxMagic(): Boolean = size > 13 &&
        this[0] == 'I'.code.toByte() && this[1] == 'M'.code.toByte() &&
        this[2] == 'G'.code.toByte() && this[3] == 'X'.code.toByte()

    private val dateFormat = SimpleDateFormat("dd/MM/yyyy", Locale.ROOT).apply {
        timeZone = TimeZone.getTimeZone("Asia/Ho_Chi_Minh")
    }
    private val integerRegex = Regex("""\d+""")
    private val chapterNumberRegex = Regex("""(\d+(?:[.,]\d+)?)""")

    companion object {
        // Page lists and image requests can be handled by different parser instances.
        // Keep grant metadata available across those instances within the same process.
        private val imgxGrants = Collections.synchronizedMap(
            object : LinkedHashMap<String, Pair<ImgxGrant, String>>(512, 0.75f, true) {
                override fun removeEldestEntry(
                    eldest: MutableMap.MutableEntry<String, Pair<ImgxGrant, String>>?,
                ): Boolean = size > 512
            },
        )
    }
}
