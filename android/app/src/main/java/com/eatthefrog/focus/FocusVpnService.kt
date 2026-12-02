package com.eatthefrog.focus

import android.content.Intent
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.ParcelFileDescriptor
import java.io.*
import java.net.*
import java.nio.ByteBuffer
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.*

/**
 * Routes only the virtual DNS servers through a local TUN. Ordinary traffic remains on
 * Wi-Fi/cellular, preserving end-to-end TLS and avoiding a remote VPN server. Allowed queries use
 * the active network's original DNS servers. Revocation, expiry, upstream loss or packet-loop
 * failure closes the interface. Existing VPN replacement is always preceded by Android's consent
 * dialog.
 */
class FocusVpnService : VpnService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var tunnel: ParcelFileDescriptor? = null
    private var output: FileOutputStream? = null
    private var upstreams: List<InetAddress> = emptyList()
    private var networkHandle = 0L
    private val tcp = ConcurrentHashMap<String, TcpFlow>()
    private var packetJob: Job? = null
    private var requestedStop = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        startForeground(2, focusNotification("Local DNS guard · no browsing history stored"))
        if (tunnel == null) scope.launch { establishGuard() }
        return START_NOT_STICKY
    }

    /**
     * Capture upstreams before establishing the VPN to avoid resolver loops. Link changes close the
     * tunnel; the coordinator may recreate a safe one.
     */
    private fun establishGuard() {
        try {
            val manager = getSystemService(ConnectivityManager::class.java)
            val network = manager.activeNetwork ?: error("No active network")
            networkHandle = network.networkHandle
            upstreams =
                manager.getLinkProperties(network)?.dnsServers.orEmpty().filter {
                    !it.isLoopbackAddress
                }
            check(upstreams.isNotEmpty())
            val descriptor =
                Builder()
                    .setSession("Eat the Frog · DNS only")
                    .addAddress("10.111.0.1", 32)
                    .addAddress("fd71:ea7::1", 128)
                    .addDnsServer("10.111.0.2")
                    .addDnsServer("fd71:ea7::2")
                    .addRoute("10.111.0.2", 32)
                    .addRoute("fd71:ea7::2", 128)
                    .setMtu(1500)
                    .setBlocking(true)
                    .establish() ?: error("VPN permission unavailable")
            tunnel = descriptor
            output = FileOutputStream(descriptor.fileDescriptor)
            focus.vpnRunning.value = true
            focus.network.value = "active"
            val input = FileInputStream(descriptor.fileDescriptor)
            packetJob =
                scope.launch {
                    val buffer = ByteArray(65535)
                    try {
                        while (isActive) {
                            val count = input.read(buffer)
                            if (count < 0) break
                            val packet = DnsPackets.decode(buffer.copyOf(count)) ?: continue
                            if (packet.transport == 17)
                                launch { send(DnsPackets.reply(packet, resolve(packet.payload))) }
                            else handleTcp(packet)
                        }
                    } catch (_: Exception) {
                        if (!requestedStop) focus.network.value = "degraded"
                    } finally {
                        stopSelf()
                    }
                }
            scope.launch {
                while (isActive) {
                    delay(1000)
                    if (!focus.clock.active) {
                        stopSelf()
                        break
                    }
                    // VPN itself becomes the active network; inspect underlying
                    // networks rather than mistaking our own tunnel for a switch.
                    val present = manager.allNetworks.any { it.networkHandle == networkHandle }
                    val original =
                        manager.allNetworks.firstOrNull { it.networkHandle == networkHandle }
                    val currentDns =
                        original?.let { manager.getLinkProperties(it)?.dnsServers }.orEmpty()
                    if (!present || currentDns != upstreams) {
                        focus.network.value = "degraded"
                        stopSelf()
                        break
                    }
                    tcp.entries.removeIf { System.currentTimeMillis() - it.value.touched > 30000 }
                }
            }
        } catch (_: Exception) {
            focus.network.value = "degraded"
            stopSelf()
        }
    }

    /**
     * Socket protection prevents upstream DNS from re-entering the tunnel. A truncated UDP response
     * is retried over TCP on the upstream side.
     */
    private fun resolve(query: ByteArray): ByteArray {
        val question = DnsPackets.question(query) ?: return DnsPackets.failure(query)
        if (
            focus.clock.rules.any {
                it.type == "domain" &&
                    runCatching { it.matches(question.domain) }.getOrDefault(false)
            }
        ) {
            focus.probe.value = "passed" // This checks the local rule path only.
            return DnsPackets.blocked(query, question)
        }
        for (upstream in upstreams) {
            try {
                DatagramSocket().use { socket ->
                    check(protect(socket))
                    socket.soTimeout = 1500
                    socket.connect(upstream, 53)
                    socket.send(DatagramPacket(query, query.size))
                    val buffer = ByteArray(65535)
                    val response = DatagramPacket(buffer, buffer.size)
                    socket.receive(response)
                    val answer = buffer.copyOf(response.length)
                    check(answer.size >= 12 && answer[0] == query[0] && answer[1] == query[1])
                    if ((answer[2].toInt() and 2) == 0) return answer
                }
                Socket().use { socket ->
                    check(protect(socket))
                    socket.soTimeout = 1500
                    socket.connect(InetSocketAddress(upstream, 53), 1500)
                    val out = DataOutputStream(socket.getOutputStream())
                    out.writeShort(query.size)
                    out.write(query)
                    out.flush()
                    val input = DataInputStream(socket.getInputStream())
                    val answer = ByteArray(input.readUnsignedShort())
                    input.readFully(answer)
                    check(answer.size >= 12 && answer[0] == query[0] && answer[1] == query[1])
                    return answer
                }
            } catch (_: Exception) {
                /* Try the next captured resolver without logging names. */
            }
        }
        focus.network.value = "degraded"
        focus.probe.value = "failed"
        stopSelf() // Remove the VPN rather than strand all OS DNS behind a failed upstream.
        return DnsPackets.failure(query)
    }

    @Synchronized
    private fun send(bytes: ByteArray) {
        runCatching { output?.write(bytes) }
    }

    /**
     * DNS TCP adapter handles sequence numbers, query framing and retransmitted segments for
     * virtual port 53 only. Idle flows are bounded and expire. It is not a general TCP/IP
     * implementation or arbitrary packet tunnel.
     */
    private data class TcpFlow(
        var nextClient: Long,
        var nextServer: Long,
        var touched: Long = System.currentTimeMillis(),
        var buffered: ByteArray = ByteArray(0),
        var last: ByteArray = ByteArray(0),
    )

    private suspend fun handleTcp(packet: DnsPackets.Packet) {
        val key = packet.source.joinToString("") + ":" + packet.sourcePort
        if (packet.flags and 4 != 0) {
            tcp.remove(key)
            return
        }
        if (packet.flags and 2 != 0) {
            if (tcp.size >= 64) return
            val initial = java.security.SecureRandom().nextInt().toLong() and 0xffffffffL
            val flow = TcpFlow((packet.sequence + 1) and 0xffffffffL, (initial + 1) and 0xffffffffL)
            flow.last = DnsPackets.reply(packet, ByteArray(0), initial, flow.nextClient, 0x12)
            tcp[key] = flow
            send(flow.last)
            return
        }
        val flow = tcp[key] ?: return
        flow.touched = System.currentTimeMillis()
        if (packet.payload.isNotEmpty()) {
            if (packet.sequence != flow.nextClient) {
                send(flow.last)
                return
            }
            flow.nextClient = (flow.nextClient + packet.payload.size) and 0xffffffffL
            flow.buffered += packet.payload
            if (flow.buffered.size > 65537) {
                tcp.remove(key)
                return
            }
            send(DnsPackets.reply(packet, ByteArray(0), flow.nextServer, flow.nextClient, 0x10))
            while (flow.buffered.size >= 2) {
                val length =
                    ((flow.buffered[0].toInt() and 255) shl 8) or (flow.buffered[1].toInt() and 255)
                if (flow.buffered.size < length + 2) break
                val query = flow.buffered.copyOfRange(2, length + 2)
                flow.buffered = flow.buffered.copyOfRange(length + 2, flow.buffered.size)
                val answer = resolve(query)
                val payload =
                    ByteBuffer.allocate(answer.size + 2)
                        .putShort(answer.size.toShort())
                        .put(answer)
                        .array()
                // Respect the tunnel MTU; large DNS messages use TCP segments.
                payload.asList().chunked(1200).forEach { chunk ->
                    val bytes = chunk.toByteArray()
                    flow.last =
                        DnsPackets.reply(packet, bytes, flow.nextServer, flow.nextClient, 0x18)
                    send(flow.last)
                    flow.nextServer = (flow.nextServer + bytes.size) and 0xffffffffL
                }
            }
        }
        if (packet.flags and 1 != 0) {
            flow.nextClient = (flow.nextClient + 1) and 0xffffffffL
            send(DnsPackets.reply(packet, ByteArray(0), flow.nextServer, flow.nextClient, 0x11))
            tcp.remove(key)
        }
    }

    override fun onRevoke() {
        focus.permission.edit().putBoolean("vpn", false).apply()
        focus.network.value = "denied"
        stopSelf()
    }

    override fun onDestroy() {
        requestedStop = true
        runCatching { tunnel?.close() }
        tunnel = null
        scope.cancel()
        focus.vpnRunning.value = false
        focus.probe.value = "unknown"
        if (focus.network.value == "active") focus.network.value = "inactive"
        super.onDestroy()
    }
}
