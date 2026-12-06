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
import org.json.JSONArray
import org.json.JSONObject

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
 * Ring buffer of warning alerts detected while the Flutter UI was detached,
 * replayed to Flutter on the next EventChannel attach so in-app alerts
 * survive app restarts. 7-day expiry, capped at [MAX_ALERTS] entries.
 */
object AlertStore {
    private const val KEY_ALERTS = "stored_alerts"
    private const val MAX_ALERTS = 20
    private const val MAX_AGE_MS = 7L * 24 * 60 * 60 * 1000

    fun store(context: Context, payload: Map<String, Any?>) {
        val prefs = context.getSharedPreferences(
            ScamNotificationListenerService.PREFS_NAME,
            Context.MODE_PRIVATE,
        )
        val alerts = readValid(context, prefs.getString(KEY_ALERTS, null))
        val entry = JSONObject(payload)
        alerts.put(entry)
        while (alerts.length() > MAX_ALERTS) alerts.remove(0)
        prefs.edit().putString(KEY_ALERTS, alerts.toString()).apply()
    }

    /** Returns and clears all unexpired stored alerts, oldest first. */
    fun drain(context: Context): List<Map<String, Any?>> {
        val prefs = context.getSharedPreferences(
            ScamNotificationListenerService.PREFS_NAME,
            Context.MODE_PRIVATE,
        )
        val raw = prefs.getString(KEY_ALERTS, null) ?: return emptyList()
        val alerts = readValid(context, raw)
        val drained = (0 until alerts.length())
            .map { index -> alerts.getJSONObject(index) }
            .map { json ->
                mapOf(
                    "id" to json.optString("id"),
                    "packageName" to json.optString("packageName"),
                    "appLabel" to json.optString("appLabel"),
                    "title" to json.optString("title"),
                    "bodyPreview" to json.optString("bodyPreview"),
                    "postTime" to json.optLong("postTime"),
                )
            }
        prefs.edit().remove(KEY_ALERTS).apply()
        return drained
    }

    private fun readValid(context: Context, raw: String?): JSONArray {
        if (raw.isNullOrBlank()) return JSONArray()
        return try {
            val parsed = JSONArray(raw)
            val cutoff = System.currentTimeMillis() - MAX_AGE_MS
            val valid = JSONArray()
            for (index in 0 until parsed.length()) {
                val json = parsed.getJSONObject(index)
                if (json.optLong("postTime", 0) >= cutoff) valid.put(json)
            }
            valid
        } catch (_: Exception) {
            JSONArray()
        }
    }
}

/**
 * Local-only Android NotificationListenerService.
 *
 * Respects user toggle + selected package allowlist in SharedPreferences.
 * Runs the shared offline [ScamDetector] (same rules as the Dart
 * OnDeviceDetector) and posts a local warning notification when the
 * assessment is suspicious or an attachment hint is detected.
 */
class ScamNotificationListenerService : NotificationListenerService() {

    companion object {
        const val PREFS_NAME = "securly_prefs"
        const val KEY_MONITORING_ENABLED = "monitoring_enabled"
        const val KEY_MONITORED_PACKAGES = "monitored_packages"
        const val EXTRA_ALERT_ID = "securly_alert_id"
        private const val WARNING_CHANNEL_ID = "securly_scam_warnings"

        private val DEFAULT_PACKAGES = setOf(
            "com.whatsapp",
            "org.telegram.messenger",
            "com.google.android.apps.messaging",
        )

        // Debug builds: also intercept shell notifications so the flow can be
        // exercised end-to-end via `adb shell cmd notification post`.
        private val DEBUG_PACKAGE = "com.android.shell"
    }

    override fun onListenerConnected() {
        super.onListenerConnected()
        // Android rebinds the listener automatically once notification access
        // is granted; nothing else to arm here.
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
        val isAllowed = allowedPackages.contains(pkg) ||
            (BuildConfig.DEBUG && pkg == DEBUG_PACKAGE)
        if (!isAllowed) return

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

        val assessment = ScamDetector.analyze(combined, isNotificationPreview = true)
        if (assessment.isSuspicious || assessment.isAttachmentHintOnly) {
            AlertStore.store(this, payload)
            val label = if (assessment.isAttachmentHintOnly) "Attachment received" else "Potential scam"
            postLocalWarning(
                id = sbn.id,
                alertId = payload["id"] as String,
                title = "$label in $appLabel",
                message = assessment.summary,
            )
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

    private fun postLocalWarning(id: Int, alertId: String, title: String, message: String) {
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
            putExtra(EXTRA_ALERT_ID, alertId)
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
