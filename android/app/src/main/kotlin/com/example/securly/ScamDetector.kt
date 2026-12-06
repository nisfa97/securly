package com.example.securly

/**
 * Offline scam-pattern detector for notification previews.
 *
 * Port of the Dart `OnDeviceDetector` rule set so background warnings
 * (posted while the Flutter UI is detached) use the same logic, weights,
 * and risk thresholds as the in-app analysis. No network access.
 */
object ScamDetector {

    enum class RiskLevel { LOW, MEDIUM, HIGH, CRITICAL }

    data class Assessment(
        val score: Int,
        val riskLevel: RiskLevel,
        val isSuspicious: Boolean,
        val isAttachmentHintOnly: Boolean,
        val summary: String,
        val recommendation: String,
    )

    private data class PhraseRule(
        val pattern: Regex,
        val weight: Int,
    )

    private val URL_REGEX = Regex(
        """(?i)(?:(?:https?://|www\.)[^\s<>"{}|\\^`\[\]]+)""",
    )

    private val IP_URL_REGEX = Regex(
        """(?i)^https?://\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?:/|$)""",
    )

    private val SHORTENER_REGEX = Regex(
        """(?i)(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|rb\.gy|cutt\.ly|is\.gd|shorturl\.at|s\.id)""",
    )

    private val SUSPICIOUS_TLD_REGEX = Regex(
        """(?i)\.(?:xyz|top|buzz|click|club|icu|tk|ml|ga|cf|gq|work|vip|cam|loan)(?:/|\?|$)""",
    )

    private val PHONE_REGEX = Regex(
        """(?:\+?60|01\d)[-\s]?\d{3,4}[-\s]?\d{4}|\+\d{1,3}[-\s]?\d{6,12}""",
    )

    private val ATTACHMENT_HINT_REGEX = Regex(
        """(?i)\b(?:sent (?:you )?(?:a|an) (?:document|file|pdf|attachment|apk|zip)|""" +
            """menghantar (?:dokumen|fail|lampiran)|""" +
            """received (?:a )?(?:document|file|attachment)|""" +
            """📄\s*(?:document|pdf|file)|\.apk\b|\.zip\b)\b""",
    )

    // Mirrors the 12 phrase rules in lib/services/on_device_detector.dart.
    private val PHRASE_RULES = listOf(
        // English urgency & impersonation
        PhraseRule(
            Regex("""(?i)\b(?:account\s+(?:suspended|locked|blocked|compromised|restricted)|verify\s+your\s+(?:account|identity)|urgent\s+action\s+required)\b"""),
            30,
        ),
        PhraseRule(
            Regex("""(?i)\b(?:otp|tac|verification\s+code|one[-\s]?time\s+password|pin\s+number|cvv|security\s+code)\b"""),
            35,
        ),
        PhraseRule(
            Regex("""(?i)\b(?:congratulations|you\s+(?:have\s+)?won|claim\s+your\s+prize|lottery|lucky\s+draw)\b"""),
            28,
        ),
        PhraseRule(
            Regex("""(?i)\b(?:parcel|delivery|customs|courier)\s+(?:fee|tax|held|pending|clearance)\b"""),
            28,
        ),
        PhraseRule(
            Regex("""(?i)\b(?:guaranteed\s+(?:profit|return)|instant\s+loan|crypto\s+giveaway|double\s+your\s+money)\b"""),
            30,
        ),
        PhraseRule(
            Regex("""(?i)\b(?:transfer\s+(?:now|immediately)|duitnow|wire\s+transfer|gift\s+card|usdt|wallet\s+address)\b"""),
            25,
        ),
        // Bahasa Melayu patterns
        PhraseRule(
            Regex("""(?i)\b(?:akaun\s+(?:anda\s+)?(?:digantung|disekat|dibekukan|ditutup)|kemaskini\s+maklumat\s+(?:akaun|perbankan)|pengesahan\s+segera)\b"""),
            30,
        ),
        PhraseRule(
            Regex("""(?i)\b(?:kod\s+(?:pengesahan|tac|otp)|nombor\s+tac|kata\s+laluan|nombor\s+pin)\b"""),
            35,
        ),
        PhraseRule(
            Regex("""(?i)\b(?:tahniah\s+(?:anda\s+)?(?:menang|memenangi)|tuntut\s+hadiah|cabutan\s+bertuah|wang\s+tunai)\b"""),
            28,
        ),
        PhraseRule(
            Regex("""(?i)\b(?:caj\s+(?:kurier|kastam|penghantaran)|bungkusan\s+(?:ditahan|tertunggak)|lhdn|pdrm|mahkamah|waran\s+tangkap)\b"""),
            32,
        ),
        PhraseRule(
            Regex("""(?i)\b(?:tekan\s+pautan|klik\s+(?:pautan|link)\s+(?:ini|di\s+bawah)|pelaburan\s+dijamin|pinjaman\s+(?:segera|lulus)|pindahan\s+segera)\b"""),
            28,
        ),
    )

    /** Evaluates a notification title+body with the same scoring as the Dart detector. */
    fun analyze(input: String, isNotificationPreview: Boolean = true): Assessment {
        val trimmed = input.trim()
        var score = 0

        for (rule in PHRASE_RULES) {
            if (rule.pattern.containsMatchIn(trimmed)) {
                score += rule.weight
            }
        }

        val urls = URL_REGEX.findAll(trimmed).map { it.value }.toSet()
        for (url in urls) {
            score += inspectUrl(url)
        }

        val phones = PHONE_REGEX.findAll(trimmed).map { it.value.trim() }.toSet()
        if (phones.isNotEmpty() && score > 0) {
            score += 12
        }

        val hasAttachmentHint = isNotificationPreview &&
            ATTACHMENT_HINT_REGEX.containsMatchIn(trimmed) &&
            urls.isEmpty()
        if (hasAttachmentHint && score < 15) score = 15

        val clamped = score.coerceIn(0, 100)
        val level = scoreToRiskLevel(clamped)

        val isSuspicious = level != RiskLevel.LOW
        val summary = buildSummary(level, isSuspicious, hasAttachmentHint)
        val recommendation = buildRecommendation(level, hasAttachmentHint)

        return Assessment(
            score = clamped,
            riskLevel = level,
            isSuspicious = isSuspicious,
            isAttachmentHintOnly = hasAttachmentHint,
            summary = summary,
            recommendation = recommendation,
        )
    }

    private fun inspectUrl(url: String): Int {
        val lower = url.lowercase()
        var weight = 0

        if (IP_URL_REGEX.containsMatchIn(lower)) weight += 35
        if (lower.contains("xn--")) weight += 35
        if (SHORTENER_REGEX.containsMatchIn(lower)) weight += 20
        if (SUSPICIOUS_TLD_REGEX.containsMatchIn(lower)) weight += 20
        if (lower.startsWith("http://")) weight += 15
        if (weight == 0) weight = 10 // External URL detected

        return weight
    }

    private fun scoreToRiskLevel(score: Int): RiskLevel = when {
        score >= 70 -> RiskLevel.CRITICAL
        score >= 45 -> RiskLevel.HIGH
        score >= 20 -> RiskLevel.MEDIUM
        else -> RiskLevel.LOW
    }

    private fun buildSummary(
        level: RiskLevel,
        isSuspicious: Boolean,
        isAttachmentHint: Boolean,
    ): String {
        if (isAttachmentHint) {
            return "Notification indicates a document or file was received. " +
                "Share the actual file into Securly to inspect it safely."
        }
        if (!isSuspicious) {
            return "No obvious scam patterns detected offline."
        }
        return when (level) {
            RiskLevel.CRITICAL ->
                "High-confidence scam indicators detected offline. Do not click links or share codes."
            RiskLevel.HIGH ->
                "Multiple suspicious scam indicators detected offline."
            RiskLevel.MEDIUM ->
                "Some suspicious signals detected offline. Review carefully before interacting."
            RiskLevel.LOW -> "Low preliminary risk offline."
        }
    }

    private fun buildRecommendation(level: RiskLevel, isAttachmentHint: Boolean): String {
        if (isAttachmentHint) {
            return "Open the messaging app and use Share -> Securly on the attachment itself."
        }
        return when (level) {
            RiskLevel.CRITICAL, RiskLevel.HIGH ->
                "Do not reply, transfer funds, or share OTP/TAC codes."
            RiskLevel.MEDIUM ->
                "Verify the sender independently before clicking any link or opening attachments."
            RiskLevel.LOW ->
                "Stay cautious if the sender asks for money, credentials, or urgent action."
        }
    }
}
