package com.eatthefrog.focus

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Minimal IP framing for a DNS-only VPN. Only virtual resolver /32 and /128 routes enter the
 * tunnel; normal internet packets never need forwarding. IPv4 fragments/IPv6 extension headers are
 * rejected rather than misparsed.
 */
object DnsPackets {
    data class Packet(
        val source: ByteArray,
        val destination: ByteArray,
        val sourcePort: Int,
        val destinationPort: Int,
        val transport: Int,
        val payload: ByteArray,
        val sequence: Long = 0,
        val acknowledgment: Long = 0,
        val flags: Int = 0,
    )

    private fun u16(data: ByteArray, at: Int) =
        ((data[at].toInt() and 255) shl 8) or (data[at + 1].toInt() and 255)

    private fun u32(data: ByteArray, at: Int) =
        ByteBuffer.wrap(data, at, 4).int.toLong() and 0xffffffffL

    /** Validate lengths before reading any field supplied by the IP stack. */
    fun decode(bytes: ByteArray): Packet? =
        runCatching {
                require(bytes.size >= 20)
                val version = (bytes[0].toInt() and 255) ushr 4
                val offset: Int
                val protocol: Int
                val source: ByteArray
                val destination: ByteArray
                val total: Int
                if (version == 4) {
                    offset = (bytes[0].toInt() and 15) * 4
                    total = u16(bytes, 2)
                    require(offset >= 20 && total <= bytes.size && total >= offset + 8)
                    require((u16(bytes, 6) and 0x3fff) == 0)
                    protocol = bytes[9].toInt() and 255
                    source = bytes.copyOfRange(12, 16)
                    destination = bytes.copyOfRange(16, 20)
                } else {
                    require(version == 6 && bytes.size >= 48)
                    offset = 40
                    total = u16(bytes, 4) + 40
                    require(total <= bytes.size)
                    protocol = bytes[6].toInt() and 255
                    source = bytes.copyOfRange(8, 24)
                    destination = bytes.copyOfRange(24, 40)
                }
                require(protocol == 17 || protocol == 6)
                val port = u16(bytes, offset + 2)
                require(port == 53)
                var start = offset + 8
                var sequence = 0L
                var acknowledgment = 0L
                var flags = 0
                if (protocol == 17) require(u16(bytes, offset + 4) == total - offset)
                else {
                    require(total >= offset + 20)
                    start = offset + ((bytes[offset + 12].toInt() and 255) ushr 4) * 4
                    require(start in (offset + 20)..total)
                    sequence = u32(bytes, offset + 4)
                    acknowledgment = u32(bytes, offset + 8)
                    flags = bytes[offset + 13].toInt() and 255
                }
                Packet(
                    source,
                    destination,
                    u16(bytes, offset),
                    port,
                    protocol,
                    bytes.copyOfRange(start, total),
                    sequence,
                    acknowledgment,
                    flags,
                )
            }
            .getOrNull()

    /** Internet checksum including the IPv4/IPv6 transport pseudo-header. */
    private fun checksum(bytes: ByteArray): Int {
        var sum = 0L
        var i = 0
        while (i < bytes.size) {
            sum +=
                ((bytes[i].toInt() and 255) shl 8) +
                    if (i + 1 < bytes.size) bytes[i + 1].toInt() and 255 else 0
            i += 2
        }
        while ((sum ushr 16) > 0) sum = (sum and 65535) + (sum ushr 16)
        return sum.toInt().inv() and 65535
    }

    /** Construct a reverse-direction UDP/TCP reply with valid checksums. */
    fun reply(
        packet: Packet,
        payload: ByteArray,
        sequence: Long = 0,
        acknowledgment: Long = 0,
        flags: Int = 0,
    ): ByteArray {
        val tcp = packet.transport == 6
        val transportSize = if (tcp) 20 else 8
        val ipv6 = packet.source.size == 16
        val ipSize = if (ipv6) 40 else 20
        val result = ByteArray(ipSize + transportSize + payload.size)
        val out = ByteBuffer.wrap(result).order(ByteOrder.BIG_ENDIAN)
        if (ipv6) {
            out.putInt(0x60000000)
            out.putShort((transportSize + payload.size).toShort())
            out.put(packet.transport.toByte())
            out.put(64)
        } else {
            out.put(0x45)
            out.put(0)
            out.putShort(result.size.toShort())
            out.putInt(0)
            out.put(64)
            out.put(packet.transport.toByte())
            out.putShort(0)
        }
        out.put(packet.destination)
        out.put(packet.source)
        out.putShort(53)
        out.putShort(packet.sourcePort.toShort())
        if (tcp) {
            out.putInt(sequence.toInt())
            out.putInt(acknowledgment.toInt())
            out.put(0x50)
            out.put(flags.toByte())
            out.putShort(65535.toShort())
            out.putShort(0)
            out.putShort(0)
        } else {
            out.putShort((transportSize + payload.size).toShort())
            out.putShort(0)
        }
        out.put(payload)
        val transport = result.copyOfRange(ipSize, result.size)
        val pseudo = ByteBuffer.allocate(if (ipv6) 40 else 12).order(ByteOrder.BIG_ENDIAN)
        pseudo.put(packet.destination)
        pseudo.put(packet.source)
        if (ipv6) {
            pseudo.putInt(transport.size)
            pseudo.putInt(packet.transport)
        } else {
            pseudo.put(0)
            pseudo.put(packet.transport.toByte())
            pseudo.putShort(transport.size.toShort())
        }
        val check = checksum(pseudo.array() + transport).let { if (it == 0) 65535 else it }
        out.putShort(ipSize + if (tcp) 16 else 6, check.toShort())
        if (!ipv6) out.putShort(10, checksum(result.copyOfRange(0, 20)).toShort())
        return result
    }

    data class Question(val domain: String, val end: Int)

    /**
     * Parse one uncompressed question with bounded labels. Android's resolver emits this form;
     * unsupported messages get SERVFAIL without data logging.
     */
    fun question(query: ByteArray): Question? =
        runCatching {
                require(query.size >= 17 && u16(query, 4) == 1 && (query[2].toInt() and 0x80) == 0)
                var index = 12
                val labels = mutableListOf<String>()
                while (true) {
                    val count = query[index++].toInt() and 255
                    if (count == 0) break
                    require(count in 1..63 && index + count < query.size)
                    labels += String(query, index, count, Charsets.US_ASCII)
                    index += count
                }
                require(index + 4 <= query.size && labels.joinToString(".").length <= 253)
                Question(labels.joinToString("."), index + 4)
            }
            .getOrNull()

    /** NXDOMAIN has bounded negative caching and no TLS interception. */
    fun blocked(query: ByteArray, question: Question): ByteArray {
        val bytes = ByteArrayOutputStream()
        val out = DataOutputStream(bytes)
        out.writeShort(u16(query, 0))
        out.writeShort(0x8083 or (u16(query, 2) and 0x0100))
        out.writeShort(1)
        out.writeShort(0)
        out.writeShort(1)
        out.writeShort(0)
        out.write(query, 12, question.end - 12)
        val soa = ByteArrayOutputStream()
        val data = DataOutputStream(soa)
        data.write(byteArrayOf(9) + "localhost".toByteArray() + byteArrayOf(0))
        data.write(
            byteArrayOf(10) +
                "hostmaster".toByteArray() +
                byteArrayOf(9) +
                "localhost".toByteArray() +
                byteArrayOf(0)
        )
        listOf(1, 60, 60, 60, 5).forEach { data.writeInt(it) }
        out.writeShort(0xc00c)
        out.writeShort(6)
        out.writeShort(1)
        out.writeInt(5)
        out.writeShort(soa.size())
        out.write(soa.toByteArray())
        return bytes.toByteArray()
    }

    fun failure(query: ByteArray): ByteArray {
        if (query.size < 12) return ByteArray(0)
        return query.copyOfRange(0, 12).apply {
            this[2] = (0x80 or (query[2].toInt() and 1)).toByte()
            this[3] = 0x82.toByte()
            for (i in 4..11) this[i] = 0
        }
    }
}
