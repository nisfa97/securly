package com.example.securly

import android.Manifest
import android.app.Activity
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import android.provider.Settings
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodChannel
import java.security.MessageDigest
import java.util.UUID

class MainActivity : FlutterActivity() {

    companion object {
        private const val METHOD_CHANNEL = "com.example.securly/platform"
        private const val SHARE_EVENT_CHANNEL = "com.example.securly/shared_items"
        private const val NOTIFICATION_EVENT_CHANNEL = "com.example.securly/notifications"
        private const val REQUEST_PICK_FILE = 4101
        private const val REQUEST_POST_NOTIFICATIONS = 4102
        private val URL_REGEX = Regex("""https?://[^\s<>"{}|\\^`\[\]]+""", RegexOption.IGNORE_CASE)
    }

    private var initialSharedItem: Map<String, Any?>? = null
    private var pendingAlertId: String? = null
    private var shareEventSink: EventChannel.EventSink? = null
    private var notificationEventSink: EventChannel.EventSink? = null
    private var pendingFilePickResult: MethodChannel.Result? = null
    private var pendingPermissionResult: MethodChannel.Result? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        initialSharedItem = extractSharedItem(intent)
        pendingAlertId = intent?.getStringExtra(ScamNotificationListenerService.EXTRA_ALERT_ID)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        val alertId = intent.getStringExtra(ScamNotificationListenerService.EXTRA_ALERT_ID)
        if (alertId != null) {
            pendingAlertId = alertId
        }
        val item = extractSharedItem(intent) ?: return
        val sink = shareEventSink
        if (sink != null) {
            runOnUiThread { sink.success(item) }
        } else {
            initialSharedItem = item
        }
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)

        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, METHOD_CHANNEL)
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "isNotificationAccessEnabled" -> {
                        result.success(isNotificationServiceEnabled())
                    }
                    "openNotificationAccessSettings" -> {
                        startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
                        result.success(null)
                    }
                    "isMonitoringEnabled" -> {
                        val prefs = getSharedPreferences(
                            ScamNotificationListenerService.PREFS_NAME,
                            Context.MODE_PRIVATE,
                        )
                        result.success(
                            prefs.getBoolean(
                                ScamNotificationListenerService.KEY_MONITORING_ENABLED,
                                false,
                            ),
                        )
                    }
                    "setMonitoringEnabled" -> {
                        val enabled = call.argument<Boolean>("enabled") ?: false
                        val prefs = getSharedPreferences(
                            ScamNotificationListenerService.PREFS_NAME,
                            Context.MODE_PRIVATE,
                        )
                        prefs.edit()
                            .putBoolean(
                                ScamNotificationListenerService.KEY_MONITORING_ENABLED,
                                enabled,
                            )
                            .apply()
                        result.success(null)
                    }
                    "setMonitoredPackages" -> {
                        val packages = call.argument<List<String>>("packages") ?: emptyList()
                        val prefs = getSharedPreferences(
                            ScamNotificationListenerService.PREFS_NAME,
                            Context.MODE_PRIVATE,
                        )
                        prefs.edit()
                            .putStringSet(
                                ScamNotificationListenerService.KEY_MONITORED_PACKAGES,
                                packages.toSet(),
                            )
                            .apply()
                        result.success(null)
                    }
                    "consumePendingAlertId" -> {
                        result.success(pendingAlertId)
                        pendingAlertId = null
                    }
                    "areNotificationsEnabled" -> {
                        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as
                            android.app.NotificationManager
                        result.success(manager.areNotificationsEnabled())
                    }
                    "requestNotificationPermission" -> {
                        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
                            result.success(true)
                        } else if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) ==
                            PackageManager.PERMISSION_GRANTED
                        ) {
                            result.success(true)
                        } else {
                            if (pendingPermissionResult != null) {
                                result.error("BUSY", "Permission request already open", null)
                                return@setMethodCallHandler
                            }
                            pendingPermissionResult = result
                            requestPermissions(
                                arrayOf(Manifest.permission.POST_NOTIFICATIONS),
                                REQUEST_POST_NOTIFICATIONS,
                            )
                        }
                    }
                    "consumeInitialSharedItem" -> {
                        result.success(initialSharedItem)
                        initialSharedItem = null
                    }
                    "pickFile" -> {
                        if (pendingFilePickResult != null) {
                            result.error("BUSY", "File picker already open", null)
                            return@setMethodCallHandler
                        }
                        pendingFilePickResult = result
                        val pickIntent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                            addCategory(Intent.CATEGORY_OPENABLE)
                            type = "*/*"
                        }
                        @Suppress("DEPRECATION")
                        startActivityForResult(pickIntent, REQUEST_PICK_FILE)
                    }
                    "readFileBytes" -> {
                        val uriStr = call.argument<String>("uri")
                        if (uriStr.isNullOrBlank()) {
                            result.success(null)
                        } else {
                            try {
                                val bytes = contentResolver.openInputStream(Uri.parse(uriStr))?.use {
                                    it.readBytes()
                                }
                                result.success(bytes)
                            } catch (e: Exception) {
                                result.error("READ_FAILED", e.message, null)
                            }
                        }
                    }
                    else -> result.notImplemented()
                }
            }

        EventChannel(flutterEngine.dartExecutor.binaryMessenger, SHARE_EVENT_CHANNEL)
            .setStreamHandler(object : EventChannel.StreamHandler {
                override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
                    shareEventSink = events
                }

                override fun onCancel(arguments: Any?) {
                    shareEventSink = null
                }
            })

        EventChannel(flutterEngine.dartExecutor.binaryMessenger, NOTIFICATION_EVENT_CHANNEL)
            .setStreamHandler(object : EventChannel.StreamHandler {
                override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
                    notificationEventSink = events
                    // Replay warnings detected while the UI was detached so
                    // in-app alerts survive app restarts.
                    for (payload in AlertStore.drain(this@MainActivity)) {
                        events?.success(payload)
                    }
                    NotificationEventBus.listener = { payload ->
                        runOnUiThread { notificationEventSink?.success(payload) }
                    }
                }

                override fun onCancel(arguments: Any?) {
                    notificationEventSink = null
                    NotificationEventBus.listener = null
                }
            })
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray,
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQUEST_POST_NOTIFICATIONS) {
            val callback = pendingPermissionResult
            pendingPermissionResult = null
            val granted = grantResults.isNotEmpty() &&
                grantResults[0] == PackageManager.PERMISSION_GRANTED
            callback?.success(granted)
        }
    }

    @Deprecated("Required for FlutterActivity compatibility without ActivityResultRegistry coupling")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQUEST_PICK_FILE) {
            val callback = pendingFilePickResult
            pendingFilePickResult = null
            if (resultCode == Activity.RESULT_OK && data?.data != null) {
                callback?.success(buildFileMap(data.data!!, sourceLabel = "File Picker"))
            } else {
                callback?.success(null)
            }
        }
    }

    private fun isNotificationServiceEnabled(): Boolean {
        val flat = Settings.Secure.getString(contentResolver, "enabled_notification_listeners")
            ?: return false
        val expected = ComponentName(this, ScamNotificationListenerService::class.java).flattenToString()
        return flat.split(":").any { it.equals(expected, ignoreCase = true) }
    }

    private fun extractSharedItem(intent: Intent?): Map<String, Any?>? {
        if (intent == null) return null
        val action = intent.action
        if (action != Intent.ACTION_SEND && action != Intent.ACTION_SEND_MULTIPLE) {
            return null
        }
        val type = intent.type ?: "text/plain"

        // Read CharSequence (handles SpannableString from Chrome/WhatsApp/Telegram)
        val charSeqText = intent.getCharSequenceExtra(Intent.EXTRA_TEXT)?.toString()?.trim()
            ?: intent.getStringArrayListExtra(Intent.EXTRA_TEXT)?.firstOrNull()?.trim()
            ?: intent.clipData?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.text?.toString()?.trim()

        if (type.startsWith("text/") && !charSeqText.isNullOrEmpty()) {
            val urlMatch = URL_REGEX.find(charSeqText)?.value
            val isPureUrl = urlMatch != null && charSeqText == urlMatch
            return mapOf(
                "id" to UUID.randomUUID().toString(),
                "contentType" to if (isPureUrl) "url" else "text",
                "textContent" to if (isPureUrl) null else charSeqText,
                "url" to urlMatch,
                "sourceLabel" to "Android Share-to-Scan",
            )
        }

        val uri: Uri? = if (action == Intent.ACTION_SEND_MULTIPLE) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM, Uri::class.java)?.firstOrNull()
            } else {
                @Suppress("DEPRECATION")
                intent.getParcelableArrayListExtra<Uri>(Intent.EXTRA_STREAM)?.firstOrNull()
            }
        } else {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
            } else {
                @Suppress("DEPRECATION")
                intent.getParcelableExtra(Intent.EXTRA_STREAM)
            }
        } ?: intent.clipData?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.uri

        if (uri != null) {
            return buildFileMap(uri, sourceLabel = "Android Share-to-Scan", mimeOverride = type)
        }

        if (!charSeqText.isNullOrEmpty()) {
            val urlMatch = URL_REGEX.find(charSeqText)?.value
            val isPureUrl = urlMatch != null && charSeqText == urlMatch
            return mapOf(
                "id" to UUID.randomUUID().toString(),
                "contentType" to if (isPureUrl) "url" else "text",
                "textContent" to if (isPureUrl) null else charSeqText,
                "url" to urlMatch,
                "sourceLabel" to "Android Share-to-Scan",
            )
        }
        return null
    }

    private fun buildFileMap(
        uri: Uri,
        sourceLabel: String,
        mimeOverride: String? = null,
    ): Map<String, Any?> {
        var fileName = "shared_file"
        var fileSize: Long? = null

        contentResolver.query(uri, null, null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) {
                val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                if (nameIdx >= 0) fileName = cursor.getString(nameIdx) ?: fileName
                if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) fileSize = cursor.getLong(sizeIdx)
            }
        }

        val mimeType = contentResolver.getType(uri) ?: mimeOverride ?: "application/octet-stream"
        val isImage = mimeType.startsWith("image/")
        val sha256 = computeSha256(uri)

        return mapOf(
            "id" to UUID.randomUUID().toString(),
            "contentType" to if (isImage) "image" else "file",
            "fileName" to fileName,
            "mimeType" to mimeType,
            "fileSizeBytes" to fileSize,
            "fileUri" to uri.toString(),
            "fileSha256" to sha256,
            "sourceLabel" to sourceLabel,
        )
    }

    private fun computeSha256(uri: Uri): String? {
        return try {
            val digest = MessageDigest.getInstance("SHA-256")
            contentResolver.openInputStream(uri)?.use { input ->
                val buffer = ByteArray(8192)
                var read: Int
                while (input.read(buffer).also { read = it } > 0) {
                    digest.update(buffer, 0, read)
                }
            }
            digest.digest().joinToString("") { "%02x".format(it) }
        } catch (_: Exception) {
            null
        }
    }
}
