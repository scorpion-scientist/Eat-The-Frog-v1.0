package com.eatthefrog.focus

import android.app.*
import android.content.Intent
import android.os.IBinder
import android.os.SystemClock
import kotlinx.coroutines.*
import org.json.JSONObject

/**
 * Foreground device coordinator. Polling and expiration are independent jobs: offline requests
 * cannot postpone local expiry. Android may still stop a service; process death removes the VPN,
 * and accessibility then fails open.
 */
class FocusAgentService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var started = false

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        startForeground(1, focusNotification("Your devices, one focus session"))
        if (!started) {
            started = true
            synchronize()
        }
        return START_NOT_STICKY // Explicit reopen/resync after process death.
    }

    private fun synchronize() {
        val runtime = focus
        scope.launch {
            runtime.database.policies().current()?.let { runtime.clock.restoreVersion(it.version) }
            var delayMillis = 5000L
            while (isActive) {
                try {
                    val began = SystemClock.elapsedRealtime()
                    val raw = runtime.api.request("GET", "/v1/devices/me/policy", device = true)
                    val policy = FocusPolicy.parse(raw)
                    runtime.clock.accept(
                        policy,
                        runtime.secrets.get("device_id"),
                        SystemClock.elapsedRealtime() - began,
                    )
                    runtime.database
                        .policies()
                        .save(PolicyRecord(version = policy.version, json = raw))
                    reconcileVpn()
                    // Give the VPN startup a chance to establish its interface;
                    // ACK partial while permission or startup is still pending.
                    delay(300)
                    val needsApps = runtime.clock.rules.any { it.type == "android_package" }
                    val needsDns = runtime.clock.rules.any { it.type == "domain" }
                    val errors = mutableListOf<String>()
                    if (needsApps && !runtime.appGuard.value)
                        errors += "Accessibility permission missing"
                    if (needsDns && runtime.network.value != "active")
                        errors += "DNS guard ${runtime.network.value}"
                    runtime.api.request(
                        "POST",
                        "/v1/devices/me/ack",
                        JSONObject()
                            .put("policy_version", policy.version)
                            .put("status", if (errors.isEmpty()) "applied" else "partial")
                            .put("error", errors.joinToString("; ")),
                        device = true,
                    )
                    runtime.notice.value = ""
                    delayMillis = 5000
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (_: Exception) {
                    runtime.notice.value = "Device sync unavailable. Saved policy expires locally."
                    delayMillis = (delayMillis * 2).coerceAtMost(60000)
                }
                delay(delayMillis)
            }
        }
        scope.launch {
            while (isActive) {
                reconcileVpn()
                delay(500)
            }
        }
        scope.launch {
            while (isActive) {
                runCatching {
                    runtime.api.request(
                        "POST",
                        "/v1/devices/me/heartbeat",
                        JSONObject()
                            .put("applied_version", runtime.clock.version)
                            .put(
                                "app_status",
                                if (!runtime.appGuard.value) "denied"
                                else if (runtime.clock.active) "active" else "inactive",
                            )
                            .put("network_status", runtime.network.value)
                            .put("dns_probe", runtime.probe.value),
                        device = true,
                    )
                }
                delay(15000)
            }
        }
    }

    /**
     * A VPN is requested only after the permission screen's explicit consent. App blocking remains
     * usable when network permission is absent.
     */
    private fun reconcileVpn() {
        val needsDns = focus.clock.rules.any { it.type == "domain" }
        if (!needsDns) {
            stopService(Intent(this, FocusVpnService::class.java))
            focus.network.value = "inactive"
        } else if (!focus.permission.getBoolean("vpn", false)) focus.network.value = "denied"
        else if (!focus.vpnRunning.value && android.net.VpnService.prepare(this) == null) {
            startForegroundService(Intent(this, FocusVpnService::class.java))
        } else if (android.net.VpnService.prepare(this) != null) focus.network.value = "denied"
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }
}

/** One low-importance channel and a return-to-app action for both services. */
fun android.content.Context.focusNotification(message: String): Notification {
    val manager = getSystemService(NotificationManager::class.java)
    manager.createNotificationChannel(
        NotificationChannel("focus", "Focus session", NotificationManager.IMPORTANCE_LOW)
    )
    val intent =
        PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE,
        )
    return Notification.Builder(this, "focus")
        .setContentTitle("Eat the Frog")
        .setContentText(message)
        .setSmallIcon(android.R.drawable.ic_lock_idle_alarm)
        .setContentIntent(intent)
        .setOngoing(true)
        .build()
}
