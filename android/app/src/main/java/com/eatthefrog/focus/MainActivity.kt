package com.eatthefrog.focus

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.time.Instant
import kotlinx.coroutines.delay
import net.openid.appauth.*

/**
 * Native controller composition root. Permission dialogs and OAuth stay in the Activity; session
 * and device state live in a lifecycle-aware ViewModel.
 */
class MainActivity : ComponentActivity() {
    private val model: FocusViewModel by viewModels()
    private lateinit var oauth: AuthorizationService
    private val notifications =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) {}
    private val vpnConsent =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            if (result.resultCode == RESULT_OK) {
                focus.permission.edit().putBoolean("vpn", true).apply()
                focus.startAgent()
            }
        }
    private val signIn =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            val data = result.data ?: return@registerForActivityResult
            val response = AuthorizationResponse.fromIntent(data)
            val error = AuthorizationException.fromIntent(data)
            if (response == null) {
                model.message.value = error?.errorDescription ?: "Sign-in cancelled"
                return@registerForActivityResult
            }
            val state = AuthState(response, error)
            oauth.performTokenRequest(response.createTokenExchangeRequest()) { token, exception ->
                state.update(token, exception)
                if (token != null && state.isAuthorized) {
                    focus.secrets.set("oauth", state.jsonSerializeString())
                    focus.secrets.set("dev_token", "")
                } else model.message.value = "Couldn't exchange sign-in code"
            }
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        oauth = AuthorizationService(this)
        setContent { FrogTheme { FocusApp(model, ::requestVpn, ::beginSignIn) } }
    }

    override fun onDestroy() {
        oauth.dispose()
        super.onDestroy()
    }

    /**
     * AppAuth uses browser authorization + PKCE, with no embedded passwords or client secret.
     * Configure a native public OAuth client and callback URI.
     */
    private fun beginSignIn(issuer: String, client: String) {
        if (!issuer.startsWith("https://") || client.isBlank()) {
            model.message.value = "Set an HTTPS issuer and public client ID"
            return
        }
        AuthorizationServiceConfiguration.fetchFromIssuer(Uri.parse(issuer)) { configuration, error
            ->
            if (configuration == null) {
                model.message.value = error?.errorDescription ?: "OIDC discovery failed"
                return@fetchFromIssuer
            }
            val request =
                AuthorizationRequest.Builder(
                        configuration,
                        client,
                        ResponseTypeValues.CODE,
                        Uri.parse("com.eatthefrog.focus:/oauth2redirect"),
                    )
                    .setScopes("openid", "profile", "offline_access")
                    .build()
            signIn.launch(oauth.getAuthorizationRequestIntent(request))
        }
    }

    private fun requestVpn() {
        if (Build.VERSION.SDK_INT >= 33)
            notifications.launch(Manifest.permission.POST_NOTIFICATIONS)
        val consent = android.net.VpnService.prepare(this)
        if (consent != null) vpnConsent.launch(consent)
        else {
            focus.permission.edit().putBoolean("vpn", true).apply()
            focus.startAgent()
        }
    }
}

private val Ink = Color(0xffedf6ef)
private val Muted = Color(0xffa7b9ac)
private val Lime = Color(0xffc2ee82)
private val Background = Color(0xff101a16)

/** Fixed accessible colors give the controller a calm, deliberate focus identity. */
@Composable
fun FrogTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme =
            darkColorScheme(
                primary = Lime,
                onPrimary = Background,
                background = Background,
                onBackground = Ink,
                surface = Color(0xff1b2922),
                onSurface = Ink,
                surfaceVariant = Color(0xff28392e),
                onSurfaceVariant = Muted,
                outline = Color(0xff526356),
            ),
        content = content,
    )
}

@Composable
private fun FrogMark() {
    Canvas(Modifier.size(40.dp)) {
        drawCircle(Lime, size.width * .36f, Offset(size.width * .5f, size.height * .57f))
        drawCircle(Lime, size.width * .16f, Offset(size.width * .29f, size.height * .28f))
        drawCircle(Lime, size.width * .16f, Offset(size.width * .71f, size.height * .28f))
        drawCircle(Background, size.width * .055f, Offset(size.width * .29f, size.height * .28f))
        drawCircle(Background, size.width * .055f, Offset(size.width * .71f, size.height * .28f))
        drawLine(
            Background,
            Offset(size.width * .37f, size.height * .64f),
            Offset(size.width * .63f, size.height * .64f),
            3.dp.toPx(),
        )
    }
}

/** Three task-focused tabs keep setup accessible without adding a web dashboard. */
@Composable
private fun FocusApp(
    model: FocusViewModel,
    requestVpn: () -> Unit,
    signIn: (String, String) -> Unit,
) {
    var tab by remember { mutableIntStateOf(0) }
    val message by model.message.collectAsState()
    val busy by model.busy.collectAsState()
    Scaffold(
        bottomBar = {
            NavigationBar(containerColor = Background) {
                listOf(
                        "Focus" to Icons.Outlined.Timer,
                        "Devices" to Icons.Outlined.Devices,
                        "Settings" to Icons.Outlined.Tune,
                    )
                    .forEachIndexed { index, item ->
                        NavigationBarItem(
                            selected = tab == index,
                            onClick = { tab = index },
                            icon = { Icon(item.second, contentDescription = null) },
                            label = { Text(item.first) },
                        )
                    }
            }
        }
    ) { padding ->
        Column(
            Modifier.fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 24.dp)
        ) {
            Row(
                Modifier.fillMaxWidth().padding(top = 24.dp, bottom = 32.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                FrogMark()
                Spacer(Modifier.width(10.dp))
                Text("eat the frog", fontSize = 22.sp, fontWeight = FontWeight.Bold)
                Spacer(Modifier.weight(1f))
                Text("v1", color = Muted)
            }
            if (busy) LinearProgressIndicator(Modifier.fillMaxWidth().padding(bottom = 12.dp))
            if (message.isNotEmpty()) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = Color(0xff40382a)),
                    modifier = Modifier.fillMaxWidth().padding(bottom = 20.dp),
                ) {
                    Text(message, Modifier.padding(16.dp), color = Color(0xffffe4b1))
                    TextButton(onClick = { model.discardRetry() }) {
                        Text("Dismiss / reset request")
                    }
                }
            }
            when (tab) {
                0 -> FocusScreen(model, { tab = 2 }, { tab = 1 })
                1 -> DevicesScreen(model)
                else -> SettingsScreen(model, requestVpn, signIn)
            }
            Spacer(Modifier.height(24.dp))
        }
    }
}

@Composable
private fun Eyebrow(text: String) {
    Text(
        text.uppercase(),
        color = Lime,
        letterSpacing = 2.sp,
        fontSize = 13.sp,
        fontWeight = FontWeight.SemiBold,
    )
}

@Composable
private fun SectionTitle(text: String) {
    Text(
        text,
        fontSize = 19.sp,
        fontWeight = FontWeight.SemiBold,
        modifier = Modifier.padding(top = 24.dp, bottom = 12.dp),
    )
}

/**
 * Session editor uses explicit device selection, service candidates and custom rules. Inputs are
 * frozen while a session is active, matching the v1 contract.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun FocusScreen(model: FocusViewModel, openSettings: () -> Unit, openDevices: () -> Unit) {
    val devices by model.devices.collectAsState()
    val session by model.session.collectAsState()
    val busy by model.busy.collectAsState()
    var minutes by remember { mutableIntStateOf(60) }
    var selected by remember { mutableStateOf(setOf<String>()) }
    var profiles by remember { mutableStateOf(setOf("YouTube", "X")) }
    var custom by remember { mutableStateOf("") }
    var packages by remember { mutableStateOf(setOf<String>()) }
    var pickApps by remember { mutableStateOf(false) }
    var endConfirmation by remember { mutableStateOf(false) }
    var remaining by remember { mutableLongStateOf(0) }
    LaunchedEffect(session) {
        while (true) {
            remaining =
                session?.optString("expires_at")?.let {
                    runCatching {
                            java.time.Duration.between(Instant.now(), Instant.parse(it))
                                .seconds
                                .coerceAtLeast(0)
                        }
                        .getOrDefault(0)
                } ?: 0
            delay(1000)
        }
    }
    LaunchedEffect(devices) { selected = selected.intersect(devices.map { it.id }.toSet()) }
    Eyebrow(if (session == null) "Make room for what matters" else "Your focus is in progress")
    Text(
        if (session == null) "One thing at a time." else "Stay with your intention.",
        fontSize = 34.sp,
        lineHeight = 40.sp,
        fontWeight = FontWeight.Bold,
        modifier = Modifier.padding(top = 10.dp, bottom = 10.dp),
    )
    Text("Pause the distractions. Keep the momentum.", color = Muted, fontSize = 16.sp)
    Spacer(Modifier.height(28.dp))
    Card(
        colors = CardDefaults.cardColors(containerColor = Color(0xff263b2b)),
        shape = RoundedCornerShape(28.dp),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(Modifier.padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            Icon(
                Icons.Outlined.Spa,
                contentDescription = null,
                tint = Lime,
                modifier = Modifier.size(30.dp),
            )
            Text(
                if (session == null) "YOUR NEXT FOCUS SESSION" else "TIME TO FOCUS",
                color = Lime,
                letterSpacing = 1.sp,
                fontSize = 13.sp,
                modifier = Modifier.padding(top = 14.dp),
            )
            val value =
                if (session == null) "${minutes.toString().padStart(2,'0')}:00"
                else
                    "%02d:%02d:%02d".format(remaining / 3600, remaining % 3600 / 60, remaining % 60)
            Text(
                value,
                fontFamily = FontFamily.Monospace,
                fontSize = 54.sp,
                fontWeight = FontWeight.Light,
                modifier = Modifier.padding(vertical = 16.dp),
            )
            Text(
                if (session == null) "A small commitment. A meaningful difference."
                else "Each paired device keeps its own timer.",
                color = Muted,
            )
            if (session == null)
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.padding(top = 16.dp),
                ) {
                    listOf(25, 45, 60, 90).forEach { value ->
                        FilterChip(
                            selected = minutes == value,
                            onClick = { minutes = value },
                            label = { Text("${value}m") },
                        )
                    }
                }
        }
    }
    if (session != null) {
        SectionTitle("Device delivery")
        val deliveries = session!!.optJSONArray("deliveries") ?: org.json.JSONArray()
        for (i in 0 until deliveries.length()) {
            val item = deliveries.getJSONObject(i)
            Row(Modifier.fillMaxWidth().padding(vertical = 8.dp)) {
                Text(item.getString("name"), Modifier.weight(1f))
                Text(item.getString("status"), color = Lime)
            }
            if (item.optString("error", "").isNotEmpty() && !item.isNull("error"))
                Text(item.getString("error"), color = Muted)
        }
        Text(
            "Delivery is separate from current permission and DNS health. Check Devices for the latest report.",
            color = Muted,
            modifier = Modifier.padding(top = 12.dp),
        )
        OutlinedButton(
            onClick = { endConfirmation = true },
            enabled = !busy,
            modifier = Modifier.fillMaxWidth().padding(top = 24.dp),
        ) {
            Text("End session early")
        }
    } else {
        SectionTitle("What would you like to pause?")
        serviceProfiles.forEach { profile ->
            Card(
                onClick = {
                    profiles =
                        if (profile.name in profiles) profiles - profile.name
                        else profiles + profile.name
                },
                modifier = Modifier.fillMaxWidth().padding(bottom = 8.dp),
            ) {
                Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(profile.name, fontWeight = FontWeight.SemiBold)
                        Text(profile.caption, color = Muted, fontSize = 14.sp)
                    }
                    Checkbox(
                        checked = profile.name in profiles,
                        onCheckedChange = {
                            profiles = if (it) profiles + profile.name else profiles - profile.name
                        },
                    )
                }
            }
        }
        OutlinedTextField(
            value = custom,
            onValueChange = { custom = it },
            label = { Text("Other domains") },
            placeholder = { Text("example.com, another.com") },
            modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
            minLines = 2,
        )
        TextButton(onClick = { pickApps = true }) {
            Icon(Icons.Outlined.Apps, null)
            Spacer(Modifier.width(8.dp))
            Text("Choose Android apps (${packages.size})")
        }
        Text(
            "Service profiles are starting rules. Encrypted DNS and existing streams can bypass DNS filtering.",
            color = Muted,
            fontSize = 14.sp,
        )
        SectionTitle("Where will you focus?")
        if (devices.isEmpty())
            OutlinedButton(onClick = openDevices, modifier = Modifier.fillMaxWidth()) {
                Text("Pair your first device")
            }
        devices.forEach { device ->
            Row(
                Modifier.fillMaxWidth().padding(vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(
                    if (device.platform == "android") Icons.Outlined.Smartphone
                    else Icons.Outlined.Laptop,
                    null,
                    tint = Muted,
                )
                Column(Modifier.weight(1f).padding(start = 12.dp)) {
                    Text(device.name)
                    Text(
                        if (device.fresh) "Recently seen" else "Offline or not yet reporting",
                        color = Muted,
                        fontSize = 14.sp,
                    )
                }
                Checkbox(
                    device.id in selected,
                    { selected = if (it) selected + device.id else selected - device.id },
                )
            }
        }
        Button(
            onClick = {
                model.start(
                    selected,
                    minutes,
                    serviceProfiles.filter { it.name in profiles },
                    custom,
                    packages,
                )
            },
            enabled = !busy && selected.isNotEmpty(),
            shape = RoundedCornerShape(16.dp),
            contentPadding = PaddingValues(18.dp),
            modifier = Modifier.fillMaxWidth().padding(top = 24.dp),
        ) {
            Icon(Icons.Outlined.PlayArrow, null)
            Spacer(Modifier.width(8.dp))
            Text("Start focus", fontWeight = FontWeight.Bold, fontSize = 17.sp)
        }
        if (model.runtime.secrets.get("api").isEmpty())
            TextButton(onClick = openSettings) { Text("Connect your API in Settings") }
    }
    if (endConfirmation)
        AlertDialog(
            onDismissRequest = { endConfirmation = false },
            title = { Text("End this focus session?") },
            text = {
                Text(
                    "Online devices will receive an ended policy. Offline devices keep their existing timer until it expires."
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        model.end()
                        endConfirmation = false
                    }
                ) {
                    Text("End session")
                }
            },
            dismissButton = {
                TextButton(onClick = { endConfirmation = false }) { Text("Keep focusing") }
            },
        )
    if (pickApps) AppPicker(model.runtime.app, packages, { packages = it }, { pickApps = false })
}

@Composable
private fun DevicesScreen(model: FocusViewModel) {
    val devices by model.devices.collectAsState()
    val token by model.pairing.collectAsState()
    val busy by model.busy.collectAsState()
    var revoke by remember { mutableStateOf<OwnedDevice?>(null) }
    Eyebrow("Explicitly paired. Always yours.")
    Text(
        "Your focus, together.",
        fontSize = 32.sp,
        fontWeight = FontWeight.Bold,
        modifier = Modifier.padding(vertical = 12.dp),
    )
    Text(
        "Only devices you pair receive policies. Everyone else on your network keeps their normal connection.",
        color = Muted,
    )
    Button(
        onClick = { model.pairThisPhone() },
        enabled = !busy && model.runtime.secrets.get("device_token").isEmpty(),
        modifier = Modifier.fillMaxWidth().padding(top = 24.dp),
    ) {
        Text("Pair this Android phone")
    }
    OutlinedButton(
        onClick = { model.createPairing() },
        enabled = !busy,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Text("Pair a Windows computer")
    }
    if (token.isNotEmpty())
        Card(modifier = Modifier.fillMaxWidth().padding(top = 16.dp)) {
            Column(Modifier.padding(20.dp)) {
                Text("One-time pairing token", fontWeight = FontWeight.Bold)
                Text(
                    "Expires in 5 minutes. Paste into the Windows agent's enrollment prompt.",
                    color = Muted,
                    modifier = Modifier.padding(vertical = 8.dp),
                )
                Text(token, fontFamily = FontFamily.Monospace, fontSize = 14.sp)
                TextButton(
                    onClick = {
                        model.runtime.app
                            .getSystemService(ClipboardManager::class.java)
                            .setPrimaryClip(ClipData.newPlainText("One-time pairing token", token))
                    }
                ) {
                    Text("Copy token")
                }
            }
        }
    SectionTitle("Paired devices")
    if (devices.isEmpty())
        Text(
            "No paired devices yet. Connect your account in Settings, then pair this phone.",
            color = Muted,
        )
    devices.forEach { device ->
        Card(Modifier.fillMaxWidth().padding(bottom = 12.dp)) {
            Column(Modifier.padding(20.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        if (device.platform == "android") Icons.Outlined.Smartphone
                        else Icons.Outlined.Laptop,
                        null,
                        tint = Lime,
                    )
                    Text(
                        device.name,
                        Modifier.weight(1f).padding(start = 12.dp),
                        fontWeight = FontWeight.Bold,
                    )
                    IconButton(onClick = { revoke = device }) {
                        Icon(Icons.Outlined.LinkOff, contentDescription = "Unpair ${device.name}")
                    }
                }
                Text(
                    if (device.fresh) "Recently reported" else "Offline / health unknown",
                    color = Muted,
                )
                HorizontalDivider(Modifier.padding(vertical = 12.dp))
                Text(
                    "Desired version ${device.desired} · reported ${device.applied}",
                    fontSize = 14.sp,
                )
                Text(
                    "DNS: ${device.network}   Apps: ${device.apps}",
                    color = Muted,
                    fontSize = 14.sp,
                )
            }
        }
    }
    revoke?.let { device ->
        AlertDialog(
            onDismissRequest = { revoke = null },
            title = { Text("Unpair ${device.name}?") },
            text = {
                Text(
                    "Its credential will stop working. Any offline policy expires on its existing local timer."
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        model.revoke(device.id)
                        revoke = null
                    }
                ) {
                    Text("Unpair")
                }
            },
            dismissButton = { TextButton(onClick = { revoke = null }) { Text("Cancel") } },
        )
    }
}

/**
 * Setup presents disclosures before OS permission prompts. Credentials are encrypted; the account
 * token and device enrollment are separate identities.
 */
@Composable
private fun SettingsScreen(
    model: FocusViewModel,
    requestVpn: () -> Unit,
    signIn: (String, String) -> Unit,
) {
    val runtime = model.runtime
    var api by remember {
        mutableStateOf(
            runtime.secrets.get("api").ifEmpty {
                if (BuildConfig.DEBUG) "http://10.0.2.2:3000" else ""
            }
        )
    }
    var issuer by remember { mutableStateOf(runtime.secrets.get("issuer")) }
    var client by remember { mutableStateOf(runtime.secrets.get("client")) }
    var token by remember { mutableStateOf(runtime.secrets.get("dev_token")) }
    val guard by runtime.appGuard.collectAsState()
    val network by runtime.network.collectAsState()
    val notice by runtime.notice.collectAsState()
    var vpnDialog by remember { mutableStateOf(false) }
    Eyebrow("A little setup. A lot more space.")
    Text(
        "Make it yours.",
        fontSize = 32.sp,
        fontWeight = FontWeight.Bold,
        modifier = Modifier.padding(vertical = 12.dp),
    )
    SectionTitle("Connect your account")
    OutlinedTextField(
        api,
        { api = it },
        label = { Text("API URL") },
        singleLine = true,
        modifier = Modifier.fillMaxWidth(),
    )
    OutlinedTextField(
        issuer,
        { issuer = it },
        label = { Text("OIDC issuer URL") },
        singleLine = true,
        modifier = Modifier.fillMaxWidth().padding(top = 12.dp),
    )
    OutlinedTextField(
        client,
        { client = it },
        label = { Text("Public OAuth client ID") },
        singleLine = true,
        modifier = Modifier.fillMaxWidth().padding(top = 12.dp),
    )
    Button(
        onClick = {
            if (
                runtime.secrets.get("device_token").isNotEmpty() &&
                    api.trimEnd('/') != runtime.secrets.get("api").trimEnd('/')
            )
                model.message.value = "Unpair this phone before changing its API"
            else {
                runtime.secrets.set("api", api)
                runtime.secrets.set("issuer", issuer)
                runtime.secrets.set("client", client)
                signIn(issuer, client)
            }
        },
        modifier = Modifier.fillMaxWidth().padding(top = 12.dp),
    ) {
        Text("Save & sign in with browser")
    }
    if (BuildConfig.DEBUG) {
        SectionTitle("Local development")
        Text(
            "Emulator API: 10.0.2.2. Development credentials are disabled in release builds.",
            color = Muted,
        )
        OutlinedTextField(
            token,
            { token = it },
            label = { Text("Development bearer token") },
            visualTransformation = PasswordVisualTransformation(),
            modifier = Modifier.fillMaxWidth().padding(top = 12.dp),
        )
        OutlinedButton(
            onClick = {
                if (
                    runtime.secrets.get("device_token").isNotEmpty() &&
                        api.trimEnd('/') != runtime.secrets.get("api").trimEnd('/')
                )
                    model.message.value = "Unpair this phone before changing its API"
                else {
                    runtime.secrets.set("api", api)
                    runtime.secrets.set("dev_token", token)
                    runtime.secrets.set("oauth", "")
                    model.message.value = "Local settings saved"
                }
            },
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text("Save development connection")
        }
    }
    SectionTitle("On this phone")
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(20.dp)) {
            Text(
                "App guard · ${if(guard)"connected" else "permission needed"}",
                fontWeight = FontWeight.SemiBold,
            )
            Text(
                "Checks foreground app package names and shows a focus reminder. No screen text, passwords or keystrokes are read.",
                color = Muted,
                modifier = Modifier.padding(top = 8.dp),
            )
            TextButton(
                onClick = {
                    runtime.app.startActivity(
                        Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)
                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    )
                }
            ) {
                Text("Open accessibility settings")
            }
            HorizontalDivider(Modifier.padding(vertical = 12.dp))
            Text("DNS guard · $network", fontWeight = FontWeight.SemiBold)
            Text(
                "Filters DNS locally during sessions. This occupies Android's single VPN slot. Other VPNs need to disconnect. App blocking works independently.",
                color = Muted,
                modifier = Modifier.padding(top = 8.dp),
            )
            TextButton(onClick = { vpnDialog = true }) { Text("Enable local DNS guard") }
            TextButton(
                onClick = {
                    runtime.permission.edit().putBoolean("vpn", false).apply()
                    runtime.app.stopService(Intent(runtime.app, FocusVpnService::class.java))
                }
            ) {
                Text("Turn off DNS guard")
            }
            TextButton(onClick = { runtime.startAgent() }) { Text("Resume device synchronization") }
        }
    }
    if (notice.isNotEmpty()) Text(notice, color = Muted, modifier = Modifier.padding(top = 16.dp))
    SectionTitle("Built for voluntary focus")
    Text(
        "No router changes, browsing history, TLS interception or tamper-proof promises. Local timers expire without the server. Offline cancellation takes effect when a device reconnects or its timer ends.",
        color = Muted,
    )
    if (vpnDialog)
        AlertDialog(
            onDismissRequest = { vpnDialog = false },
            title = { Text("Use the local DNS guard?") },
            text = {
                Text(
                    "Android supports one VPN at a time. Continuing may replace your existing VPN. Eat the Frog routes only DNS to an on-device filter; permitted traffic stays on your network. Encrypted DNS and existing streams may bypass it."
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        vpnDialog = false
                        requestVpn()
                    }
                ) {
                    Text("Continue to Android consent")
                }
            },
            dismissButton = { TextButton(onClick = { vpnDialog = false }) { Text("Cancel") } },
        )
}

/** Launcher-visible installed apps only: no QUERY_ALL_PACKAGES permission. */
@Composable
private fun AppPicker(
    context: android.content.Context,
    selected: Set<String>,
    change: (Set<String>) -> Unit,
    close: () -> Unit,
) {
    val apps = remember {
        context.packageManager
            .queryIntentActivities(
                Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER),
                0,
            )
            .map { it.activityInfo.packageName to it.loadLabel(context.packageManager).toString() }
            .filter { it.first != context.packageName }
            .distinctBy { it.first }
            .sortedBy { it.second.lowercase() }
    }
    AlertDialog(
        onDismissRequest = close,
        title = { Text("Apps to pause") },
        text = {
            Column(Modifier.heightIn(max = 400.dp).verticalScroll(rememberScrollState())) {
                if (apps.isEmpty()) Text("No other launcher apps found")
                apps.forEach { (id, name) ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(
                            id in selected,
                            { change(if (it) selected + id else selected - id) },
                        )
                        Text(name)
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = close) { Text("Done") } },
    )
}
