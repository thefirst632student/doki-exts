package org.dokiteam.doki.parsers.site.vi

import okhttp3.Headers
import org.dokiteam.doki.parsers.MangaLoaderContext
import org.dokiteam.doki.parsers.MangaSourceParser
import org.dokiteam.doki.parsers.config.ConfigKey
import org.dokiteam.doki.parsers.core.PagedMangaParser
import org.dokiteam.doki.parsers.model.*
import org.dokiteam.doki.parsers.util.*
import org.dokiteam.doki.parsers.util.json.getStringOrNull
import org.dokiteam.doki.parsers.util.json.mapJSONNotNull
import org.json.JSONObject
import org.jsoup.nodes.Document
import org.jsoup.nodes.Element
import org.jsoup.parser.Parser
import java.text.SimpleDateFormat
import java.util.EnumSet
import java.util.Locale

/**
 * TruyenVi (truyenvi.com).
 *
 * Selectors are based on captured catalog, manga detail, genre, and chapter
 * documents. Search uses the JSON endpoint observed in the autocomplete HAR.
 */
@MangaSourceParser("TRUYENVI", "TruyenVi", "vi")
internal class TruyenViParser(context: MangaLoaderContext) :
    PagedMangaParser(context, MangaParserSource.TRUYENVI, pageSize = 30, searchPageSize = 10) {

    override val configKeyDomain = ConfigKey.Domain("truyenvi.com")

    override val availableSortOrders: Set<SortOrder> = EnumSet.of(
        SortOrder.UPDATED,
        SortOrder.NEWEST,
        SortOrder.POPULARITY,
        SortOrder.ALPHABETICAL,
    )

    // The website exposes one genre per listing URL, and its search API does
    // not accept genre filters.
    override val filterCapabilities: MangaListFilterCapabilities
        get() = MangaListFilterCapabilities(isSearchSupported = true)

    override suspend fun getFilterOptions(): MangaListFilterOptions {
        // The index is paginated (30 genres per page). Loading the first page
        // offers the most prominent genres without making hundreds of requests.
        val document = webClient.httpGet("https://$domain/the-loai").parseHtml()
        return MangaListFilterOptions(availableTags = parseGenreOptions(document))
    }

    // Image hosts (s1..s6.truyenvi.com) receive the main site's Referer.
    override fun getRequestHeaders(): Headers = Headers.Builder()
        .add("User-Agent", config[userAgentKey])
        .add("Referer", "https://$domain/")
        .build()

    override suspend fun getListPage(page: Int, order: SortOrder, filter: MangaListFilter): List<Manga> {
        val query = filter.query?.trim().orEmpty()
        if (query.isNotEmpty()) {
            val url = "https://$domain/ktt_search/tim-truyen/?term=${query.urlEncoded()}&page=$page"
            return parseSearchResults(webClient.httpGet(url).parseJson())
        }

        val path = listPath(page, order, filter.tags.firstOrNull()) ?: return emptyList()
        return parseCatalog(webClient.httpGet("https://$domain$path").parseHtml())
    }

    internal fun listPath(page: Int, order: SortOrder, tag: MangaTag? = null): String? {
        return if (tag != null) {
            // /the-loai/oneshot/1 observed in the genre-list HAR.
            val slug = tag.key.takeIf { TAG_SLUG.matches(it) } ?: return null
            "/the-loai/$slug/$page"
        } else {
            val category = when (order) {
                SortOrder.NEWEST -> "moi-dang"
                SortOrder.POPULARITY -> "xem-nhieu"
                SortOrder.ALPHABETICAL -> "a-z"
                else -> "cap-nhat-chuong-moi"
            }
            "/danh-sach-truyen/$category/$page"
        }
    }

    internal fun parseSearchResults(json: JSONObject): List<Manga> {
        val items = json.optJSONArray("items") ?: return emptyList()
        return items.mapJSONNotNull { item ->
            val raw = item.getStringOrNull("value") ?: return@mapJSONNotNull null
            val slug = raw.substringBefore('?').trim('/').removePrefix("truyen/")
            if (slug.isBlank() || '/' in slug) return@mapJSONNotNull null
            val path = "/truyen/$slug/"
            Manga(
                id = generateUid(path),
                title = Parser.unescapeEntities(item.getStringOrNull("label") ?: slug, false),
                altTitles = emptySet(),
                url = path,
                publicUrl = path.toAbsoluteUrl(domain),
                rating = RATING_UNKNOWN,
                contentRating = null,
                coverUrl = item.getStringOrNull("thumbnail")?.toAbsoluteUrl(domain),
                tags = emptySet(),
                state = null,
                authors = emptySet(),
                source = source,
            )
        }
    }

    internal fun parseCatalog(doc: Document): List<Manga> {
        // All four catalog sorts and genre listings have 30 browse-bookcontent
        // cards. Selecting titles within these cards excludes recommended books.
        return doc.select("#content-page .browse-bookcontent h5 a.rdthumbs[href^='/truyen/']")
            .mapNotNull { link ->
                val path = link.attrOrNull("href")?.let(::storyPath) ?: return@mapNotNull null
                val card = link.closest(".browse-bookcontent")
                val cover = card?.selectFirst("img.comic-thumbnail")?.src()
                Manga(
                    id = generateUid(path),
                    title = link.attrOrNull("title") ?: link.text(),
                    altTitles = emptySet(),
                    url = path,
                    publicUrl = path.toAbsoluteUrl(domain),
                    rating = RATING_UNKNOWN,
                    contentRating = null,
                    coverUrl = cover,
                    tags = emptySet(),
                    state = null,
                    authors = emptySet(),
                    source = source,
                )
            }.distinctBy { it.url }
    }

    internal fun parseGenreOptions(doc: Document): Set<MangaTag> =
        doc.select("#content-page .genre-grid--all a.genre-card[href^='/the-loai/']")
            .mapNotNull { anchor ->
                val path = anchor.attrOrNull("href") ?: return@mapNotNull null
                val slug = path.removePrefix("/the-loai/").substringBefore('/')
                val title = anchor.selectFirst(".genre-card-title")?.textOrNull()
                if (title == null || !TAG_SLUG.matches(slug)) null
                else MangaTag(title = title, key = slug, source = source)
            }.toSet()

    override suspend fun getDetails(manga: Manga): Manga {
        val doc = webClient.httpGet(manga.url.toAbsoluteUrl(domain)).parseHtml()
        return parseDetails(doc, manga)
    }

    internal fun parseDetails(doc: Document, manga: Manga): Manga {
        // Constrain metadata to the main detail pane, not the "similar" sidebar.
        val pane = doc.selectFirst("#content-page .description-contens")
        val title = pane?.selectFirst("h1")?.textOrNull()
        val cover = pane?.selectFirst("img.comic-thumbnail")?.src()
            ?: doc.selectFirst("meta[property=og:image]")?.attrOrNull("content")
        val description = pane?.selectFirst("[data-description-content]")
            ?.html()?.takeIf { it.isNotBlank() }
            ?: doc.selectFirst("meta[name=description]")?.attrOrNull("content")
        val tags = pane?.select("a[href^='/the-loai/']")?.mapNotNull { link ->
            val slug = link.attr("href").removePrefix("/the-loai/").substringBefore('/')
            if (!TAG_SLUG.matches(slug)) null
            else MangaTag(title = link.text(), key = slug, source = source)
        }?.toSet().orEmpty()

        // The captured detail page does not publish a reliable author or state.
        // Keep existing values rather than trying to derive them from free text.
        return manga.copy(
            title = title ?: manga.title,
            largeCoverUrl = cover ?: manga.largeCoverUrl,
            coverUrl = manga.coverUrl ?: cover,
            description = description ?: manga.description,
            tags = if (tags.isNotEmpty()) tags else manga.tags,
            chapters = parseChapters(doc, manga.url),
        )
    }

    internal fun parseChapters(doc: Document, mangaUrl: String): List<MangaChapter> {
        val parentPath = storyPath(mangaUrl) ?: return emptyList()
        // Detail: table with <time datetime="...">; reader: two dropdowns
        // containing the same chapter URLs. Never use general sidebar links.
        val links = doc.select(
            "#content-page .table-responsive-sm table.table-striped tbody tr td:first-child a[href], " +
                "#manga_index option[value], #manga_index2 option[value]",
        )
        val distinct = LinkedHashMap<String, Element>()
        for (element in links) {
            val raw = element.attrOrNull(if (element.normalName() == "option") "value" else "href")
                ?: continue
            val path = relativeStoryPath(raw) ?: continue
            if (path.startsWith(parentPath) && path != parentPath) {
                val remaining = path.removePrefix(parentPath).trimEnd('/')
                if (remaining.isNotEmpty() && '/' !in remaining) distinct.putIfAbsent(path, element)
            }
        }

        return distinct.entries.mapIndexed { index, (path, element) ->
            val date = element.closest("tr")?.selectFirst("time[datetime], time[title]")
            val title = element.attrOrNull("title") ?: element.textOrNull()
            val number = parseChapterNumber(path, parentPath, title.orEmpty())
                ?: (distinct.size - index).toFloat()
            MangaChapter(
                id = generateUid(path),
                title = title,
                number = number,
                volume = parseVolumeNumber(path, parentPath, title.orEmpty()),
                url = path,
                scanlator = null,
                uploadDate = parseUploadDate(date?.attrOrNull("datetime", "title")),
                branch = null,
                source = source,
            )
        }.sortedBy { it.number }
    }

    override suspend fun getPages(chapter: MangaChapter): List<MangaPage> {
        val chapterUrl = chapter.url.toAbsoluteUrl(domain)
        val doc = webClient.httpGet(chapterUrl).parseHtml()
        val pages = parsePages(doc)
        if (pages.isNotEmpty() && !hasAgeConfirmationGate(doc)) return pages
        // Only send a chapter URL on our own domain to the age-valid endpoint.
        if (!chapterUrl.startsWith("https://$domain/truyen/")) return pages

        // Some chapters return an age-confirmation page instead of the reader.
        // HAR: GET /age-valid?url=<chapter URL> -> 302 to that chapter ->
        // HTML containing the page images. Retry at most once, only when the
        // initial document is gated or has no reader images.
        val response = webClient.httpGet(
            ageConfirmationUrl(chapterUrl),
            Headers.Builder()
                .add("User-Agent", config[userAgentKey])
                .add("Referer", chapterUrl)
                .build(),
        )
        // OkHttp normally follows redirects. Handle clients configured not to
        // follow them, but only accept a redirect back to this chapter.
        val redirect = response.takeIf { it.isRedirect }?.header("Location")
        if (redirect != null) {
            response.close()
            return if (redirect.toAbsoluteUrl(domain) == chapterUrl) {
                parsePages(webClient.httpGet(chapterUrl).parseHtml())
            } else {
                emptyList()
            }
        }
        return parsePages(response.parseHtml())
    }

    internal fun ageConfirmationUrl(chapterUrl: String): String =
        "https://$domain/age-valid?url=${chapterUrl.urlEncoded()}"

    internal fun hasAgeConfirmationGate(doc: Document): Boolean =
        doc.selectFirst("#age_confirm, #btn_age_confirm, a[href*='/age-valid?']") != null

    internal fun parsePages(doc: Document): List<MangaPage> {
        // The captured chapter has 24 images directly inside the reader body.
        return doc.select("#content-page .iq-card-body > div > img.img-fluid")
            .mapNotNull { image ->
                val url = image.src() ?: return@mapNotNull null
                if (!url.startsWith("https://") && !url.startsWith("http://")) return@mapNotNull null
                MangaPage(id = generateUid(url), url = url, preview = null, source = source)
            }.distinctBy { it.url }
    }

    private fun storyPath(raw: String): String? {
        val path = relativeStoryPath(raw) ?: return null
        val parts = path.trim('/').split('/')
        return if (parts.size == 2 && parts[0] == "truyen" && parts[1].isNotBlank()) {
            "/truyen/${parts[1]}/"
        } else null
    }

    private fun relativeStoryPath(raw: String): String? {
        val path = raw.toRelativeUrl(domain).substringBefore('?').substringBefore('#')
        return if (path.startsWith("/truyen/")) path.trimEnd('/') + '/' else null
    }

    private fun chapterRemainder(url: String, parentPath: String): String {
        val chapterSlug = url.trimEnd('/').substringAfterLast('/')
        val mangaSlug = parentPath.trimEnd('/').substringAfterLast('/')
        return chapterSlug.removePrefix("$mangaSlug-")
    }

    private fun parseChapterNumber(url: String, parentPath: String, title: String): Float? {
        val remainder = chapterRemainder(url, parentPath)
        // Interpret numbers only in the chapter-specific part of the URL. Do
        // not require a known chapter prefix (ch/c/t/ep/etc. are arbitrary).
        val oneshot = ONESHOT.containsMatchIn(remainder)
        if (!oneshot) {
            LEADING_NUMBER.find(remainder)?.let { match ->
                val decimal = match.groupValues[2].ifEmpty { match.groupValues[3] }
                val number = (match.groupValues[1] +
                    if (decimal.isEmpty()) "" else ".$decimal").toFloatOrNull()
                if (number != null && !isStandaloneYear(remainder, match.groups[1]!!.range)) {
                    return number
                }
            }
        }

        // A one-shot marker is not a filter: numbered one-shots still keep
        // their actual chapter number. With no usable number, use chapter 1.
        extractNumber(remainder, allowVolumeOnly = !oneshot)?.let { return it }
        if (oneshot) return 1f

        val titleIsOneshot = ONESHOT.containsMatchIn(title)
        extractNumber(title, allowVolumeOnly = !titleIsOneshot)?.let { return it }
        return if (titleIsOneshot) 1f else null
    }

    private fun extractNumber(value: String, allowVolumeOnly: Boolean = true): Float? {
        // Volume markers are deliberately limited to unambiguous labels.
        // Other numeric prefixes can still denote chapters, but never invent
        // volume metadata from unknown labels (e.g. tome2, arc2).
        val volumeRanges = VOLUME_PREFIX.findAll(value)
            .mapNotNull { it.groups[1]?.range }.toList()
        val allNumbers = NUMBER_TOKEN.findAll(value).toList()
        val candidates = allNumbers.filter { match ->
            val range = match.groups[1]!!.range
            volumeRanges.none { it == range } && !isStandaloneYear(value, range)
        }
        if (candidates.isEmpty()) {
            // A volume-only entry (v4) must still have a chapter number,
            // but do not confuse vol2-2024 with chapter 2 or 2024.
            val only = allNumbers.singleOrNull()
            return if (allowVolumeOnly && only != null &&
                volumeRanges.any { it == only.groups[1]!!.range }
            ) only.value.replace(',', '.').toFloatOrNull() else null
        }

        // TruyenVi has 3-5 == chapter 3.5. Recognize this for any chapter
        // prefix, provided both tokens are eligible chapter numbers.
        val fraction = HYPHEN_FRACTION.findAll(value).lastOrNull { match ->
            val start = match.groups[1]!!.range.first
            val end = match.groups[2]!!.range.last
            candidates.any { it.range.first == start } &&
                candidates.any { it.range.last == end }
        }
        if (fraction != null) {
            return (fraction.groupValues[1] + "." + fraction.groupValues[2]).toFloatOrNull()
        }

        // With multiple non-volume numbers, the final one is usually the
        // chapter number (arc2-episode7 -> 7). Standalone release years have
        // already been excluded (episode7-2024 -> 7).
        return candidates.last().value.replace(',', '.').toFloatOrNull()
    }

    private fun isStandaloneYear(value: String, range: IntRange): Boolean {
        val year = value.substring(range).toIntOrNull() ?: return false
        return year in 1900..2099 &&
            value.getOrNull(range.first - 1)?.isLetterOrDigit() != true &&
            value.getOrNull(range.last + 1)?.isLetterOrDigit() != true
    }

    private fun parseVolumeNumber(url: String, parentPath: String, title: String): Int {
        for (value in listOf(chapterRemainder(url, parentPath), title)) {
            VOLUME_PREFIX.find(value)?.groupValues?.get(1)?.toIntOrNull()?.let { return it }
        }
        return 0
    }

    private fun parseUploadDate(value: String?): Long {
        if (value.isNullOrBlank()) return 0L
        for (pattern in DATE_PATTERNS) {
            val parsed = SimpleDateFormat(pattern, Locale.ROOT).parseSafe(value)
            if (parsed > 0L) return parsed
        }
        return 0L
    }

    private companion object {
        val TAG_SLUG = Regex("(?:[a-zA-Z0-9-]|%[A-Fa-f0-9]{2})+")
        val VOLUME_PREFIX = Regex(
            "(?i)(?:^|[\\s._-])(?:volume|vol|v)[\\s._-]*([0-9]+)(?=$|[^\\p{L}\\p{N}])",
        )
        // This is only a strong hint for numbering, never a requirement for
        // including a chapter. Unknown specials fall back to list position.
        val ONESHOT = Regex(
            "(?i)(?:^|[^\\p{L}\\p{N}])one[\\s._-]*shot(?=$|[^\\p{L}\\p{N}])",
        )
        // Numeric chapter at the beginning of the chapter-specific slug.
        val LEADING_NUMBER = Regex("^([0-9]+)(?:[.,]([0-9]+)|-([0-9]))?(?:-|$)")
        // Extract numbers without requiring a known chapter prefix.
        val NUMBER_TOKEN = Regex("(?<![0-9])([0-9]+(?:[.,][0-9]+)?)(?![0-9])")
        val HYPHEN_FRACTION = Regex("(?<![0-9])([0-9]{1,3})-([0-9])(?=$|[-_])")
        val DATE_PATTERNS = listOf("yyyy-MM-dd'T'HH:mm:ssXXX", "dd-MM-yyyy HH:mm:ss", "dd-MM-yyyy")
    }
}
