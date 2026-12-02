package com.eatthefrog.focus

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import java.util.UUID
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import org.json.JSONArray
import org.json.JSONObject

/**
 * Observable controller state. OS enforcement is owned by foreground services, so
 * navigation/rotation never owns or restarts the local session deadline.
 */
class FocusViewModel(app: Application) : AndroidViewModel(app) {
    val runtime = app.focus
    val devices = MutableStateFlow<List<OwnedDevice>>(emptyList())
    val session = MutableStateFlow<JSONObject?>(null)
    val message = MutableStateFlow("")
    val busy = MutableStateFlow(false)
    val pairing = MutableStateFlow("")
    // Retained across a transient timeout so Start can safely retry the same
    // request. Changing inputs after a timeout requires refreshing first.
    private var retryKey: String? = null
    private var retryBody: JSONObject? = null

    init {
        viewModelScope.launch {
            while (isActive) {
                refresh()
                delay(5000)
            }
        }
    }

    private fun signedIn() =
        runtime.secrets.get("oauth").isNotEmpty() ||
            (BuildConfig.DEBUG && runtime.secrets.get("dev_token").isNotEmpty())

    /** Refresh account-owned devices and current session. This read path never
     * changes local policy or resets an enforcement deadline. */
    suspend fun refresh() {
        if (!signedIn()) return
        try {
            val list = JSONArray(runtime.api.request("GET", "/v1/devices"))
            devices.value = List(list.length()) { i -> OwnedDevice.from(list.getJSONObject(i)) }
            val text = runtime.api.request("GET", "/v1/sessions/current")
            session.value = if (text == "null") null else JSONObject(text)
        } catch (_: Exception) {
            message.value = "Can't reach the API. Device policies still expire locally."
        }
    }

    /** One action boundary handles UI errors without exposing credentials. */
    private fun action(block: suspend () -> Unit) {
        if (busy.value) return
        viewModelScope.launch {
            busy.value = true
            try {
                block()
                message.value = ""
                refresh()
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                message.value = error.message ?: "Couldn't complete that action"
            } finally {
                busy.value = false
            }
        }
    }

    /** Enroll the controller itself using the same one-use exchange as Windows.
     * Account credentials never become the local agent's device credential. */
    fun pairThisPhone() = action {
        check(runtime.secrets.get("device_token").isEmpty()) { "This phone is already paired" }
        val token =
            JSONObject(runtime.api.request("POST", "/v1/devices/pairing")).getString("token")
        val enrollment =
            JSONObject(
                runtime.api.request(
                    "POST",
                    "/v1/devices/enroll",
                    JSONObject()
                        .put("token", token)
                        .put("name", android.os.Build.MODEL)
                        .put("platform", "android"),
                    public = true,
                )
            )
        runtime.secrets.set("device_id", enrollment.getString("device_id"))
        runtime.secrets.set("device_token", enrollment.getString("device_token"))
        runtime.startAgent()
    }

    /** Keep a new Windows pairing secret in memory for its five-minute lifetime;
     * never persist it to Room or reuse it as a device bearer credential. */
    fun createPairing() = action {
        val result = JSONObject(runtime.api.request("POST", "/v1/devices/pairing"))
        pairing.value = result.getString("token")
        viewModelScope.launch {
            delay(300000)
            if (pairing.value == result.getString("token")) pairing.value = ""
        }
    }

    /** Revoke server authority first, then remove local secrets if this phone
     * was selected. Remote offline policies keep their original local expiry. */
    fun revoke(id: String) = action {
        runtime.api.request("DELETE", "/v1/devices/$id")
        if (id == runtime.secrets.get("device_id")) {
            runtime.secrets.set("device_token", "")
            runtime.secrets.set("device_id", "")
            runtime.app.stopService(
                android.content.Intent(runtime.app, FocusAgentService::class.java)
            )
            runtime.app.stopService(
                android.content.Intent(runtime.app, FocusVpnService::class.java)
            )
        }
    }

    /** Expand explicitly selected service profiles into domain/package rules.
     * Retain both the request and its idempotency key after a timeout, because
     * the server may already have committed it. Never silently retry new inputs
     * under that key, or include the controller's own package in app rules. */
    fun start(
        targets: Set<String>,
        minutes: Int,
        profiles: List<ServiceProfile>,
        custom: String,
        packages: Set<String>,
    ) = action {
        check(targets.isNotEmpty()) { "Select at least one device" }
        val rules = JSONArray()
        (profiles.flatMap { it.domains } +
                custom.split(',', '\n').map { it.trim() }.filter { it.isNotEmpty() })
            .distinct()
            .forEach {
                rules.put(
                    JSONObject()
                        .put("type", "domain")
                        .put("value", it)
                        .put("matching_mode", "domain_and_subdomains")
                )
            }
        (profiles.mapNotNull { it.androidPackage } + packages)
            .distinct()
            .filter { it != runtime.app.packageName }
            .forEach {
                rules.put(
                    JSONObject()
                        .put("type", "android_package")
                        .put("value", it)
                        .put("matching_mode", "exact")
                )
            }
        check(rules.length() > 0) { "Choose a service, app, or domain to pause" }
        val edited =
            JSONObject()
                .put("device_ids", JSONArray(targets.toList().sorted()))
                .put("duration_seconds", minutes * 60)
                .put("rules", rules)
        check(retryBody == null || retryBody.toString() == edited.toString()) {
            "A previous start may have succeeded. Refresh or reset the request before changing it."
        }
        val request = retryBody ?: edited
        val key = retryKey ?: UUID.randomUUID().toString()
        retryBody = request
        retryKey = key
        val created =
            JSONObject(runtime.api.request("POST", "/v1/sessions", request, idempotencyKey = key))
        session.value = created
        retryBody = null
        retryKey = null
        runtime.startAgent()
    }

    /** Request a newer empty policy for each target. This cannot promise an
     * instant remote unblock while a target is offline. */
    fun end() = action {
        val id = session.value?.getString("id") ?: return@action
        runtime.api.request("POST", "/v1/sessions/$id/end")
        session.value = null
        retryBody = null
        retryKey = null
    }

    /** Let the user intentionally discard a failed request before changing it. */
    fun discardRetry() {
        retryBody = null
        retryKey = null
        message.value = ""
    }
}

/** Health and desired delivery remain distinct in the UI model. */
data class OwnedDevice(
    val id: String,
    val name: String,
    val platform: String,
    val fresh: Boolean,
    val desired: Long,
    val applied: Long,
    val network: String,
    val apps: String,
) {
    companion object {
        fun from(json: JSONObject): OwnedDevice {
            val health = json.optJSONObject("health") ?: JSONObject()
            return OwnedDevice(
                json.getString("id"),
                json.getString("name"),
                json.getString("platform"),
                json.optBoolean("fresh"),
                json.getLong("desired_version"),
                health.optLong("applied_version", 0),
                health.optString("network_status", "unknown"),
                health.optString("app_status", "unknown"),
            )
        }
    }
}

/**
 * Versioned service candidates are deliberately narrow: shared google.com is never included.
 * Coverage depends on OS DNS settings and service changes.
 */
data class ServiceProfile(
    val name: String,
    val caption: String,
    val domains: List<String>,
    val androidPackage: String?,
)

val serviceProfiles =
    listOf(
        ServiceProfile(
            "YouTube",
            "Videos & shorts",
            listOf("youtube.com", "youtu.be", "googlevideo.com", "ytimg.com"),
            "com.google.android.youtube",
        ),
        ServiceProfile(
            "Instagram",
            "Feed & reels",
            listOf("instagram.com", "cdninstagram.com"),
            "com.instagram.android",
        ),
        ServiceProfile(
            "Reddit",
            "One more thread",
            listOf("reddit.com", "redd.it", "redditmedia.com"),
            "com.reddit.frontpage",
        ),
        ServiceProfile(
            "X",
            "The endless scroll",
            listOf("x.com", "twitter.com", "t.co", "twimg.com"),
            "com.twitter.android",
        ),
    )
