package com.eatthefrog.focus

import java.net.InetAddress
import org.junit.Assert.*
import org.junit.Test

/** Verify IPv4/IPv6 frames and DNS response structure independently of a TUN. */
class DnsPacketsTest {
    private fun query(): ByteArray =
        byteArrayOf(0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7) +
            "youtube".toByteArray() +
            byteArrayOf(3) +
            "com".toByteArray() +
            byteArrayOf(0, 0, 1, 0, 1)

    @Test
    fun blockedDnsPreservesQuestionAndHasShortSoa() {
        val query = query()
        val question = DnsPackets.question(query)!!
        assertEquals("youtube.com", question.domain)
        val response = DnsPackets.blocked(query, question)
        assertEquals(0x12, response[0].toInt())
        assertEquals(3, response[3].toInt() and 15)
        assertEquals(1, response[9].toInt()) // one authority SOA
        assertArrayEquals(query.copyOfRange(12, query.size), response.copyOfRange(12, query.size))
    }

    @Test
    fun bothFamiliesRoundTripAndTruncationIsRejected() {
        for ((source, destination) in
            listOf("10.111.0.2" to "10.111.0.1", "fd71:ea7::2" to "fd71:ea7::1")) {
            val packet =
                DnsPackets.Packet(
                    InetAddress.getByName(source).address,
                    InetAddress.getByName(destination).address,
                    53,
                    53,
                    17,
                    query(),
                )
            val framed = DnsPackets.reply(packet, query())
            val decoded = DnsPackets.decode(framed)!!
            assertArrayEquals(query(), decoded.payload)
            assertArrayEquals(packet.source, decoded.destination)
            assertNull(DnsPackets.decode(framed.copyOf(12)))
        }
    }

    @Test
    fun compressedOrMalformedQuestionsFailSafely() {
        assertNull(DnsPackets.question(byteArrayOf(1, 2, 3)))
        val compressed = query()
        compressed[12] = 0xc0.toByte()
        assertNull(DnsPackets.question(compressed))
    }
}
