package org.dokiteam.doki.parsers.site.vi.moetruyen

import okhttp3.Cookie
import okhttp3.CookieJar
import okhttp3.HttpUrl

/**
 * Keeps newly received cookies immediately available for MoeTruyen reader requests.
 *
 * The host app may delegate cookies to Android WebView's CookieManager, whose
 * setCookie() writes are asynchronous. A bootstrap POST immediately following the
 * chapter GET must not depend on that asynchronous round trip. The application's
 * CookieJar is still used, so existing logins and other persisted cookies work.
 *
 * This jar is attached only to MoeTruyen's own OkHttp client, not shared globally.
 */
internal class MoeTruyenSessionCookieJar(
    private val delegate: CookieJar,
) : CookieJar {
    private val recentCookies = LinkedHashMap<CookieKey, Cookie>()

    @Synchronized
    override fun saveFromResponse(url: HttpUrl, cookies: List<Cookie>) {
        delegate.saveFromResponse(url, cookies)
        val now = System.currentTimeMillis()
        for (cookie in cookies) {
            val key = CookieKey(cookie.name, cookie.domain, cookie.path)
            if (cookie.expiresAt <= now) {
                recentCookies.remove(key)
            } else {
                recentCookies[key] = cookie
            }
        }
    }

    @Synchronized
    override fun loadForRequest(url: HttpUrl): List<Cookie> {
        val now = System.currentTimeMillis()
        val iterator = recentCookies.values.iterator()
        while (iterator.hasNext()) {
            if (iterator.next().expiresAt <= now) iterator.remove()
        }

        val combined = LinkedHashMap<CookieKey, Cookie>()
        for (cookie in delegate.loadForRequest(url)) {
            if (cookie.expiresAt > now && cookie.matches(url)) {
                combined[CookieKey(cookie.name, cookie.domain, cookie.path)] = cookie
            }
        }
        // Prefer values from the current response over stale values in the host jar.
        for (cookie in recentCookies.values) {
            if (cookie.matches(url)) {
                combined[CookieKey(cookie.name, cookie.domain, cookie.path)] = cookie
            }
        }
        return combined.values.toList()
    }

    private data class CookieKey(
        val name: String,
        val domain: String,
        val path: String,
    )
}
