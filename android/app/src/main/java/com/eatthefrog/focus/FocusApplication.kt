package com.eatthefrog.focus

import android.app.Application
import android.content.Intent
import android.os.SystemClock
import androidx.room.Room
import kotlinx.coroutines.flow.MutableStateFlow

/**
 * Process-scoped dependencies are shared by Compose, accessibility and VPN. A process restart
 * starts with empty enforcement until a fresh policy arrives; persisted Room state establishes a
 * version floor, never a reboot deadline.
 */
class FocusApplication : Application() {
    lateinit var runtime: FocusRuntime
        private set

    override fun onCreate() {
        super.onCreate()
        runtime = FocusRuntime(this)
    }
}

class FocusRuntime(val app: Application) {
    val secrets = SecretStore(app)
    val api = FocusApi(app, secrets)
    val database = Room.databaseBuilder(app, FocusDatabase::class.java, "focus.db").build()
    val clock = PolicyClock(SystemClock::elapsedRealtime)
    val network = MutableStateFlow("inactive")
    val probe = MutableStateFlow("unknown")
    val appGuard = MutableStateFlow(false)
    val notice = MutableStateFlow("")
    val vpnRunning = MutableStateFlow(false)
    val permission = app.getSharedPreferences("permissions", 0)

    /** Start foreground synchronization only from an explicit user action. */
    fun startAgent() {
        if (secrets.get("device_token").isNotEmpty())
            app.startForegroundService(Intent(app, FocusAgentService::class.java))
    }
}

/** Convenient, typed access without static activities or leaked UI contexts. */
val android.content.Context.focus: FocusRuntime
    get() = (applicationContext as FocusApplication).runtime
