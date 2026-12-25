package org.dokiteam.doki.parsers.site.vi

import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import org.dokiteam.doki.parsers.MangaLoaderContext
import org.dokiteam.doki.parsers.MangaSourceParser
import org.dokiteam.doki.parsers.config.ConfigKey
import org.dokiteam.doki.parsers.core.PagedMangaParser
import org.dokiteam.doki.parsers.model.ContentRating
import org.dokiteam.doki.parsers.model.ContentType
import org.dokiteam.doki.parsers.model.Manga
import org.dokiteam.doki.parsers.model.MangaChapter
import org.dokiteam.doki.parsers.model.MangaListFilter
import org.dokiteam.doki.parsers.model.MangaListFilterCapabilities
import org.dokiteam.doki.parsers.model.MangaListFilterOptions
import org.dokiteam.doki.parsers.model.MangaPage
import org.dokiteam.doki.parsers.model.MangaParserSource
import org.dokiteam.doki.parsers.model.MangaTag
import org.dokiteam.doki.parsers.model.RATING_UNKNOWN
import org.dokiteam.doki.parsers.model.SortOrder
import org.dokiteam.doki.parsers.network.OkHttpWebClient
import org.dokiteam.doki.parsers.network.WebClient
import org.dokiteam.doki.parsers.util.attrAsAbsoluteUrlOrNull
import org.dokiteam.doki.parsers.util.generateUid
import org.dokiteam.doki.parsers.util.parseHtml
import org.dokiteam.doki.parsers.util.rateLimit
import org.dokiteam.doki.parsers.util.textOrNull
import org.dokiteam.doki.parsers.util.toAbsoluteUrl
import org.dokiteam.doki.parsers.util.urlBuilder
import org.jsoup.nodes.Document
import org.jsoup.nodes.Element
import java.util.EnumSet
import kotlin.time.Duration.Companion.seconds

private const val FAP_PAGE_SIZE = 24

@MangaSourceParser("FAPMANGA", "FapManga", "vi", ContentType.HENTAI)
internal class FapMangaParser(context: MangaLoaderContext) :
    PagedMangaParser(context, MangaParserSource.FAPMANGA, FAP_PAGE_SIZE) {

    override val configKeyDomain: ConfigKey.Domain = ConfigKey.Domain("fapmanga.com")

    override val webClient: WebClient by lazy {
        OkHttpWebClient(
            context.httpClient.newBuilder()
                .rateLimit(3, 1.seconds)
                .build(),
            source,
        )
    }

    override val availableSortOrders: Set<SortOrder>
        get() = EnumSet.of(SortOrder.UPDATED, SortOrder.POPULARITY)

    override val defaultSortOrder: SortOrder
        get() = SortOrder.UPDATED

    override val filterCapabilities: MangaListFilterCapabilities
        get() = MangaListFilterCapabilities(
            isSearchSupported = true,
            isMultipleTagsSupported = false,
            isSearchWithFiltersSupported = false,
        )

    override suspend fun getListPage(page: Int, order: SortOrder, filter: MangaListFilter): List<Manga> {
        val url = when {
            !filter.query.isNullOrBlank() -> urlBuilder().apply {
                addQueryParameter("s", filter.query)
                if (page > 1) addQueryParameter("page", page.toString())
            }.build()

            filter.tags.isNotEmpty() -> urlBuilder().apply {
                addPathSegment("the-loai")
                addPathSegment(filter.tags.first().key)
                if (page > 1) addQueryParameter("page", page.toString())
            }.build()

            else -> urlBuilder().apply {
                addPathSegment("truyen-hentai")
                if (order == SortOrder.POPULARITY) addQueryParameter("sort", "popular")
                if (page > 1) addQueryParameter("page", page.toString())
            }.build()
        }

        return webClient.httpGet(url).parseHtml()
            .select("article.manga-card")
            .mapNotNull(::mangaFromElement)
    }

    override suspend fun getFilterOptions(): MangaListFilterOptions {
        val tagsBySlug = linkedMapOf<String, MangaTag>()
        webClient.httpGet("/the-loai".toAbsoluteUrl(domain)).parseHtml()
            .select(".tag-cloud a.badge")
            .forEach { element ->
                val href = element.attrAsAbsoluteUrlOrNull("href") ?: return@forEach
                val slug = href.toHttpUrlOrNull()?.pathSegments?.lastOrNull()?.takeIf(String::isNotBlank)
                    ?: return@forEach
                val title = element.text().replace(GENRE_COUNT_REGEX, "").trim().takeIf(String::isNotBlank)
                    ?: return@forEach
                tagsBySlug.putIfAbsent(slug, MangaTag(title, slug, source))
            }

        return MangaListFilterOptions(availableTags = tagsBySlug.values.toSet())
    }

    override suspend fun getDetails(manga: Manga): Manga {
        val document = fetchMangaDocument(manga.url)
        val title = document.selectFirst(".manga-hero-info h1")?.textOrNull() ?: manga.title
        val cover = document.selectFirst(".manga-hero-cover img")
            ?.attrAsAbsoluteUrlOrNull("src")
            ?.withoutQuery()
            ?: manga.coverUrl
        val tags = document.select(".manga-hero-tags a").mapNotNullTo(linkedSetOf()) { element ->
            val name = element.textOrNull() ?: return@mapNotNullTo null
            val key = element.attrAsAbsoluteUrlOrNull("href")
                ?.toHttpUrlOrNull()
                ?.pathSegments
                ?.lastOrNull()
                ?.takeIf(String::isNotBlank)
                ?: name
            MangaTag(name, key, source)
        }

        return manga.copy(
            title = title,
            coverUrl = cover,
            largeCoverUrl = cover,
            description = document.selectFirst(".manga-hero-desc")?.html()?.takeIf(String::isNotBlank),
            tags = tags,
            contentRating = ContentRating.ADULT,
            chapters = document.toChapterList(),
        )
    }

    override suspend fun getRelatedManga(seed: Manga): List<Manga> = fetchMangaDocument(seed.url)
        .select(".card-grid article.manga-card")
        .mapNotNull(::mangaFromElement)

    override suspend fun getPages(chapter: MangaChapter): List<MangaPage> {
        return webClient.httpGet(chapter.url.toAbsoluteUrl(domain)).parseHtml()
            .select("#reader img")
            .mapIndexedNotNull { index, image ->
                val imageUrl = image.attrAsAbsoluteUrlOrNull("src")?.withoutQuery()
                    ?: return@mapIndexedNotNull null
                MangaPage(
                    id = generateUid("${chapter.url}#$index"),
                    url = imageUrl,
                    preview = null,
                    source = source,
                )
            }
    }

    private suspend fun fetchMangaDocument(url: String): Document {
        val absolute = if (url.startsWith("/truyen-hentai/")) {
            url.toAbsoluteUrl(domain)
        } else {
            "/truyen-hentai/${url.substringAfterLast('/')}".toAbsoluteUrl(domain)
        }
        return webClient.httpGet(absolute).parseHtml()
    }

    private fun mangaFromElement(element: Element): Manga? {
        val link = element.selectFirst("a.manga-card-link") ?: return null
        val absolute = link.attrAsAbsoluteUrlOrNull("href") ?: return null
        val httpUrl = absolute.toHttpUrlOrNull() ?: return null
        val slug = httpUrl.pathSegments.lastOrNull()?.takeIf(String::isNotBlank) ?: return null
        val title = link.attr("title").trim().takeIf(String::isNotBlank)
            ?: link.selectFirst(".title")?.textOrNull()
            ?: return null
        val url = "/truyen-hentai/$slug"
        val cover = element.selectFirst("img")?.attrAsAbsoluteUrlOrNull("src")?.withoutQuery()

        return Manga(
            id = generateUid(url),
            title = title,
            altTitles = emptySet(),
            url = url,
            publicUrl = url.toAbsoluteUrl(domain),
            rating = RATING_UNKNOWN,
            contentRating = ContentRating.ADULT,
            coverUrl = cover,
            tags = emptySet(),
            state = null,
            authors = emptySet(),
            source = source,
        )
    }

    private fun Document.toChapterList(): List<MangaChapter> = select("#chapterList .chapter-list-item")
        .mapIndexedNotNull { index, element ->
            val href = element.attrAsAbsoluteUrlOrNull("href")?.toHttpUrlOrNull()?.encodedPath
                ?: return@mapIndexedNotNull null
            val rawName = element.selectFirst(".chapter-list-title")?.textOrNull()
                ?: return@mapIndexedNotNull null
            val name = if (rawName == "Đọc ngay") "Oneshot" else rawName
            val number = CHAPTER_NUMBER_REGEX.find(name)?.groupValues?.get(1)?.replace(',', '.')?.toFloatOrNull() ?: 0f

            MangaChapter(
                id = generateUid(href),
                title = name,
                number = number,
                volume = 0,
                url = href,
                scanlator = null,
                uploadDate = 0L,
                branch = null,
                source = source,
            )
        }

    private fun String.withoutQuery(): String? = toHttpUrlOrNull()
        ?.newBuilder()
        ?.query(null)
        ?.build()
        ?.toString()

    private companion object {
        val GENRE_COUNT_REGEX = Regex("""\s*\(\d+\)$""")
        val CHAPTER_NUMBER_REGEX = Regex("""(?i)(?:chapter|chap|chương|chuong)\s*([0-9]+(?:[.,][0-9]+)?)""")
    }
}
