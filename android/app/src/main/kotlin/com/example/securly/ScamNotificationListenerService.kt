package com.example.securly

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification

/**
 * In-process bridge for forwarding on-device notification previews to Flutter
 * when the UI is attached. Nothing is ever uploaded automatically.
 */
object NotificationEventBus {
    @Volatile
    var listener: ((Map<String, Any?>) -> Unit)? = null

    fun emit(payload: Map<String, Any?>) {
        listener?.invoke(payload)
    }
}

/**
 * Local-only Android NotificationListenerService.
 *
 * Respects user toggle + selected package allowlist in SharedPreferences.
 * Runs lightweight offline screening and posts a local warning notification
 * when suspicious content or an attachment hint is detected.
 */
class ScamNotificationListenerService : NotificationListenerService() {

    companion object {
        const val PREFS_NAME = "securly_prefs"
        const val KEY_MONITORING_ENABLED = "monitoring_enabled"
        const val KEY_MONITORED_PACKAGES = "monitored_packages"
        private const val WARNING_CHANNEL_ID = "securly_scam_warnings"

        private val DEFAULT_PACKAGES = setOf(
            "com.whatsapp",
            "org.telegram.messenger",
            "com.google.android.apps.messaging",
        )

        private val QUICK_SCAM_REGEX = Regex(
            """(?i)\b(otp|tac|verification\s+code|account\s+suspended|akaun\s+digantung|akaun\s+disekat|kod\s+pengesahan|tahniah|lhdn|pdrm|caj\s+kurier|tekan\s+pautan|bit\.ly|tinyurl\.com)\b"""
        )

        private val ATTACHMENT_HINT_REGEX = Regex(
            """(?i)\b(sent\s+(?:you\s+)?(?:a|an)\s+(?:document|file|pdf|attachment|apk|zip)|menghantar\s+(?:dokumen|fail|lampiran)|\.apk|\.zip)\b"""
        )
    }

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        if (sbn == null) return
        val pkg = sbn.packageName ?: return
        if (pkg == applicationContext.packageName) return

        val notification = sbn.notification ?: return
        if ((notification.flags and Notification.FLAG_GROUP_SUMMARY) != 0) return

        val prefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val enabled = prefs.getBoolean(KEY_MONITORING_ENABLED, false)
        if (!enabled) return

        val allowedPackages = prefs.getStringSet(KEY_MONITORED_PACKAGES, DEFAULT_PACKAGES)
            ?: DEFAULT_PACKAGES
        if (!allowedPackages.contains(pkg)) return

        val extras = notification.extras ?: return
        val title = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString()?.trim().orEmpty()
        val bigText = extras.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString()?.trim().orEmpty()
        val text = extras.getCharSequence(Notification.EXTRA_TEXT)?.toString()?.trim().orEmpty()
        val body = if (bigText.isNotEmpty()) bigText else text

        if (title.isEmpty() && body.isEmpty()) return

        val appLabel = resolveAppLabel(pkg)
        val combined = "$title\n$body"

        val payload = mapOf(
            "id" to "${sbn.id}_${sbn.postTime}",
            "packageName" to pkg,
            "appLabel" to appLabel,
            "title" to title,
            "bodyPreview" to body,
            "postTime" to sbn.postTime,
        )
        NotificationEventBus.emit(payload)

        when {
            QUICK_SCAM_REGEX.containsMatchIn(combined) -> {
                postLocalWarning(
                    id = sbn.id,
                    title = "Potential scam in $appLabel",
                    message = "Suspicious wording or link detected offline. Tap to inspect in Securly.",
                )
            }
            ATTACHMENT_HINT_REGEX.containsMatchIn(combined) -> {
                postLocalWarning(
                    id = sbn.id,
                    title = "Attachment received in $appLabel",
                    message = "Share the actual file to Securly before opening it.",
                )
            }
        }
    }

    private fun resolveAppLabel(packageName: String): String {
        return try {
            val appInfo = packageManager.getApplicationInfo(packageName, 0)
            packageManager.getApplicationLabel(appInfo).toString()
        } catch (_: Exception) {
            packageName
        }
    }

    private fun postLocalWarning(id: Int, title: String, message: String) {
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                WARNING_CHANNEL_ID,
                "Scam Warnings",
                NotificationManager.IMPORTANCE_HIGH,
            ).apply {
                description = "On-device scam warnings from monitored messaging apps."
            }
            manager.createNotificationChannel(channel)
        }

        val launchIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pendingIntent = PendingIntent.getActivity(
            this,
            id,
            launchIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, WARNING_CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }

        val warning = builder
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle(title)
            .setContentText(message)
            .setStyle(Notification.BigTextStyle().bigText(message))
            .setAutoCancel(true)
            .setContentIntent(pendingIntent)
            .build()

        manager.notify(id + 10000, warning)
    }
}
