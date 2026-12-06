package com.example.securly

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ScamDetectorTest {

    @Test
    fun suspiciousBankScamNotificationIsFlagged() {
        val assessment = ScamDetector.analyze(
            "Bank\nYour account is suspended. Verify your account now: http://bit.ly/abc",
        )
        assertTrue(assessment.isSuspicious)
        assertEquals(ScamDetector.RiskLevel.HIGH, assessment.riskLevel)
    }

    @Test
    fun bahasaMelayuLhdnScamIsFlagged() {
        val assessment = ScamDetector.analyze(
            "LHDN\nAkaun anda digantung. Tekan pautan untuk pengesahan segera.",
        )
        assertTrue(assessment.isSuspicious)
    }

    @Test
    fun harmlessFamilyMessageIsNotFlagged() {
        val assessment = ScamDetector.analyze(
            "Mum\nAre you coming for dinner tonight? I made your favourite.",
        )
        assertFalse(assessment.isSuspicious)
        assertEquals(ScamDetector.RiskLevel.LOW, assessment.riskLevel)
    }

    @Test
    fun attachmentOnlyHintIsDetectedAndFloorsScore() {
        val assessment = ScamDetector.analyze("John sent you a document")
        assertFalse(assessment.isSuspicious)
        assertTrue(assessment.isAttachmentHintOnly)
        assertEquals(15, assessment.score)
    }

    @Test
    fun shortenedUrlAndIpUrlContributeWeight() {
        val shortened = ScamDetector.analyze("Check this out http://bit.ly/xyz")
        assertTrue(shortened.isSuspicious)

        val ipUrl = ScamDetector.analyze("Login here http://192.168.5.4/verify")
        assertEquals(ScamDetector.RiskLevel.HIGH, ipUrl.riskLevel)
    }

    @Test
    fun plainExternalUrlScoresLowExternalUrlWeight() {
        val assessment = ScamDetector.analyze("Checkout https://example.com/shop")
        // 10 (external URL) is below the medium threshold of 20.
        assertFalse(assessment.isSuspicious)
        assertEquals(10, assessment.score)
    }
}
