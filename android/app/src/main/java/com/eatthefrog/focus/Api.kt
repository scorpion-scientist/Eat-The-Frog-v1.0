package com.eatthefrog.focus

import android.content.Context
import android.net.Uri
import java.util.concurrent.TimeUnit
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import net.openid.appauth.AuthState
import net.openid.appauth.AuthorizationService
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject

/**
 * Shared HTTP client. TLS verification stays enabled, redirects are disabled, and every request has
 * a deadline. Account and device credentials are selected explicitly so one can never silently
 * substitute for the other.
 */
class FocusApi(private val context: Context, private val secrets: SecretStore) {
    private val client =
        OkHttpClient.Builder()
            .callTimeout(8, TimeUnit.SECONDS)
            .followRedirects(false)
            .followSslRedirects(false)
            .build()
    private val oauth by lazy { AuthorizationService(context) }

    /**
     * Refresh OIDC access tokens through AppAuth; debug bearer auth is an explicitly selected
     * development path and is rejected in release builds.
     */
    private suspend fun accountToken(): String {
        val dev = secrets.get("dev_token")
        if (BuildConfig.DEBUG && dev.isNotEmpty()) return dev
        val saved = secrets.get("oauth")
        check(saved.isNotEmpty()) { "Sign in before continuing" }
        val state = AuthState.jsonDeserialize(saved)
        return suspendCancellableCoroutine { continuation ->
            state.performActionWithFreshTokens(oauth) { access, _, error ->
                if (!continuation.isActive) return@performActionWithFreshTokens
                if (error != null || access == null)
                    continuation.resumeWithException(IllegalStateException("Sign in again"))
                else {
                    secrets.set("oauth", state.jsonSerializeString())
                    continuation.resume(access)
                }
            }
        }
    }

    /** JSON request errors report status and safe API detail, never tokens. */
    suspend fun request(
        method: String,
        path: String,
        body: JSONObject? = null,
        device: Boolean = false,
        public: Boolean = false,
        idempotencyKey: String? = null,
    ): String {
        val token = if (public) "" else if (device) secrets.get("device_token") else accountToken()
        return withContext(Dispatchers.IO) {
            val base = secrets.get("api").trimEnd('/')
            val uri = Uri.parse(base)
            require(
                uri.scheme == "https" ||
                    (BuildConfig.DEBUG &&
                        uri.scheme == "http" &&
                        uri.host in setOf("10.0.2.2", "127.0.0.1", "localhost"))
            ) {
                "Use HTTPS, or the debug emulator's local API"
            }
            require(
                uri.host != null &&
                    uri.userInfo == null &&
                    uri.query == null &&
                    uri.fragment == null
            )
            val builder = Request.Builder().url(base + path)
            if (token.isNotEmpty()) builder.header("Authorization", "Bearer $token")
            if (idempotencyKey != null) builder.header("Idempotency-Key", idempotencyKey)
            val payload = (body?.toString() ?: "{}").toRequestBody("application/json".toMediaType())
            builder.method(method, if (method in setOf("GET", "DELETE")) null else payload)
            client.newCall(builder.build()).execute().use { response ->
                val source = response.body?.source()
                if (source != null && source.request(1024 * 1024 + 1L))
                    error("API response exceeded size limit")
                val text = source?.readUtf8() ?: ""
                check(response.isSuccessful) {
                    val detail =
                        runCatching { JSONObject(text).optString("detail") }.getOrDefault("")
                    "API ${response.code}: ${detail.take(200)}"
                }
                text
            }
        }
    }
}
