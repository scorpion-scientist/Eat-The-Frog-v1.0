package com.eatthefrog.focus

import android.accessibilityservice.AccessibilityService
import android.content.Intent
import android.os.Bundle
import android.view.accessibility.AccessibilityEvent
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay

/**
 * Observes only the foreground package identifier, never screen text or input. The service is
 * independently enabled by the user in Android Settings.
 */
class AppGuardService : AccessibilityService() {
    override fun onServiceConnected() {
        focus.appGuard.value = true
    }

    override fun onInterrupt() {}

    override fun onDestroy() {
        focus.appGuard.value = false
        super.onDestroy()
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event?.eventType != AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) return
        val name = event.packageName?.toString() ?: return
        if (name == packageName) return
        if (focus.clock.rules.any { it.type == "android_package" && it.value == name }) {
            performGlobalAction(GLOBAL_ACTION_HOME)
            startActivity(
                Intent(this, BlockedActivity::class.java)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            )
        }
    }
}

/**
 * A brief intervention screen, with an accessible route back to the controller. It never traps the
 * user: local expiration automatically dismisses it.
 */
class BlockedActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            FrogTheme {
                var remaining by remember { mutableLongStateOf(focus.clock.remainingMillis) }
                LaunchedEffect(Unit) {
                    while (focus.clock.active) {
                        remaining = focus.clock.remainingMillis
                        delay(500)
                    }
                    finish()
                }
                Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                    Column(
                        Modifier.padding(32.dp),
                        verticalArrangement = Arrangement.Center,
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Text(
                            "A little space to focus.",
                            style = MaterialTheme.typography.headlineLarge,
                        )
                        Spacer(Modifier.height(20.dp))
                        Text(
                            "You chose to pause this app. ${remaining / 60000 + 1} minutes remain."
                        )
                        Spacer(Modifier.height(28.dp))
                        Button(
                            onClick = {
                                startActivity(
                                    Intent(this@BlockedActivity, MainActivity::class.java)
                                )
                                finish()
                            }
                        ) {
                            Text("Back to my session")
                        }
                        TextButton(onClick = { finish() }) { Text("Go home") }
                    }
                }
            }
        }
    }
}
