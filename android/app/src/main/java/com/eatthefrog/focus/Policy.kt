package com.eatthefrog.focus

import java.net.IDN
import java.time.Instant
import org.json.JSONObject

/**
 * A full device policy. Fetch-specific TTL/time are excluded from [identity]. The JSON contract is
 * intentionally small and shared with Go and OpenAPI.
 */
data class FocusPolicy(
    val schema: Int,
    val deviceId: String,
    val version: Long,
    val state: String,
    val expiresAt: String?,
    val serverTime: String,
    val ttl: Long,
    val sessionId: String?,
    val rules: List<FocusRule>,
    val raw: String,
) {
    val identity: String
        get() = "$state|$sessionId|$expiresAt|$rules"

    companion object {
        /** Parse and validate before any OS action or persistence occurs. */
        fun parse(raw: String): FocusPolicy {
            val json = JSONObject(raw)
            val rules =
                json.getJSONArray("rules").let { values ->
                    List(values.length()) { i ->
                        values.getJSONObject(i).let {
                            FocusRule(
                                it.getString("type"),
                                it.getString("value"),
                                it.getString("matching_mode"),
                            )
                        }
                    }
                }
            val policy =
                FocusPolicy(
                    json.getInt("schema_version"),
                    json.getString("device_id"),
                    json.getLong("policy_version"),
                    json.getString("state"),
                    if (json.isNull("expires_at")) null else json.getString("expires_at"),
                    json.getString("server_time"),
                    json.getLong("ttl_seconds"),
                    if (json.isNull("session_id")) null else json.getString("session_id"),
                    rules,
                    raw,
                )
            require(policy.schema == 1 && policy.version >= 0 && policy.ttl in 0..14400)
            require(policy.state in setOf("ACTIVE", "ENDED", "INACTIVE"))
            require(policy.rules.size <= 256)
            if (policy.state == "ACTIVE") {
                require(policy.expiresAt != null && policy.sessionId != null)
                Instant.parse(policy.expiresAt)
                Instant.parse(policy.serverTime)
            } else require(policy.rules.isEmpty() && policy.ttl == 0L)
            policy.rules.forEach { rule ->
                require(rule.type in setOf("domain", "android_package"))
                require(rule.mode in setOf("exact", "domain_and_subdomains"))
                if (rule.type == "android_package") {
                    require(
                        rule.mode == "exact" &&
                            rule.value.matches(
                                Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+")
                            )
                    )
                } else {
                    require(
                        rule.value == IDN.toASCII(rule.value, IDN.USE_STD3_ASCII_RULES).lowercase()
                    )
                    require(
                        rule.value.contains('.') &&
                            !rule.value.endsWith('.') &&
                            rule.value.length <= 253
                    )
                }
            }
            return policy
        }
    }
}

/** Rule matching uses labels, never arbitrary substring searches. */
data class FocusRule(val type: String, val value: String, val mode: String) {
    fun matches(domain: String): Boolean {
        val name = IDN.toASCII(domain.trimEnd('.'), IDN.USE_STD3_ASCII_RULES).lowercase()
        return name == value || (mode == "domain_and_subdomains" && name.endsWith(".$value"))
    }
}

/**
 * Pure monotonic timer core. Equal revisions can shorten a deadline, but never extend it. Android
 * elapsedRealtime includes suspend. A new process requires an authenticated fetch before restoring
 * rules; reboot therefore fails open.
 */
class PolicyClock(private val elapsed: () -> Long) {
    @Volatile
    var version = 0L
        private set

    @Volatile private var policy: FocusPolicy? = null
    @Volatile private var deadline = 0L
    val remainingMillis: Long
        get() = (deadline - elapsed()).coerceAtLeast(0)

    val active: Boolean
        get() = policy?.state == "ACTIVE" && remainingMillis > 0

    val rules: List<FocusRule>
        get() = if (active) policy?.rules.orEmpty() else emptyList()

    /** Restore the version floor only; disk state does not establish safe time. */
    fun restoreVersion(value: Long) {
        if (policy == null) version = maxOf(version, value)
    }

    @Synchronized
    fun accept(next: FocusPolicy, expectedDevice: String, transitMillis: Long) {
        require(next.deviceId == expectedDevice && next.version >= version)
        if (next.version == version && policy != null) require(next.identity == policy?.identity)
        val serverRemaining =
            next.expiresAt?.let {
                java.time.Duration.between(Instant.parse(next.serverTime), Instant.parse(it))
                    .toMillis()
            } ?: 0L
        val ttl = minOf(next.ttl * 1000, serverRemaining) - transitMillis.coerceAtLeast(0)
        var candidate = elapsed() + ttl.coerceAtLeast(0)
        if (policy != null && next.version == version) candidate = minOf(candidate, deadline)
        deadline = candidate
        policy = next
        version = next.version
    }
}
