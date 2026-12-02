package com.eatthefrog.focus

import org.junit.Assert.*
import org.junit.Test

/** JVM conformance tests cover timer/label invariants without OS permissions. */
class PolicyTest {
    private fun policy(version: Long = 1, ttl: Long = 60) =
        FocusPolicy(
            1,
            "phone",
            version,
            "ACTIVE",
            "2026-12-02T12:01:00Z",
            "2026-12-02T12:00:00Z",
            ttl,
            "session",
            listOf(FocusRule("domain", "youtube.com", "domain_and_subdomains")),
            "",
        )

    @Test
    fun labelsDoNotOverblock() {
        val rule = policy().rules.first()
        assertTrue(rule.matches("WWW.YouTube.COM."))
        assertTrue(rule.matches("a.b.youtube.com"))
        assertFalse(rule.matches("notyoutube.com"))
        assertFalse(rule.matches("youtube.com.example"))
        assertTrue(FocusRule("domain", "xn--bcher-kva.example", "exact").matches("bücher.example"))
    }

    @Test
    fun duplicatePolicyCannotExtendAndSleepExpires() {
        var elapsed = 0L
        val clock = PolicyClock { elapsed }
        clock.accept(policy(ttl = 10), "phone", 1000)
        assertEquals(9000, clock.remainingMillis)
        elapsed = 5000
        clock.accept(policy(ttl = 60), "phone", 0)
        assertEquals(4000, clock.remainingMillis)
        elapsed = 10000
        assertFalse(clock.active)
    }

    @Test
    fun restartRetainsVersionButFailsOpen() {
        val clock = PolicyClock { 0 }
        clock.restoreVersion(5)
        assertFalse(clock.active)
        assertThrows(IllegalArgumentException::class.java) { clock.accept(policy(4), "phone", 0) }
        clock.accept(policy(5), "phone", 0)
        assertTrue(clock.active)
        assertThrows(IllegalArgumentException::class.java) { clock.accept(policy(6), "guest", 0) }
    }

    @Test
    fun changedSameVersionIsRejected() {
        val clock = PolicyClock { 0 }
        clock.accept(policy(), "phone", 0)
        assertThrows(IllegalArgumentException::class.java) {
            clock.accept(policy().copy(state = "ENDED"), "phone", 0)
        }
    }
}
