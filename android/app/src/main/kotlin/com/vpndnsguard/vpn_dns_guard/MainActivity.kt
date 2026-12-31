package com.vpndnsguard.vpn_dns_guard

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.util.concurrent.Executors

class MainActivity : FlutterActivity(), MethodChannel.MethodCallHandler, EventChannel.StreamHandler {
    companion object {
        private const val CONTROL_CHANNEL = "com.vpndnsguard/control"
        private const val EVENTS_CHANNEL = "com.vpndnsguard/events"
        private const val PREFS_NAME = "vpn_dns_guard_prefs"
        private const val KEY_SETTINGS_JSON = "settings_json"
        private const val REQ_POST_NOTIFICATIONS = 2001
    }

    private lateinit var networkMonitor: NetworkMonitor
    private val mainHandler = Handler(Looper.getMainLooper())
    private val bgExecutor = Executors.newSingleThreadExecutor()

    private var eventSink: EventChannel.EventSink? = null
    @Volatile
    private var rootAvailableCache: Boolean? = null

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        networkMonitor = NetworkMonitor(applicationContext)
        DnsGuardForegroundService.ensureNotificationChannels(applicationContext)

        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, CONTROL_CHANNEL)
            .setMethodCallHandler(this)
        EventChannel(flutterEngine.dartExecutor.binaryMessenger, EVENTS_CHANNEL)
            .setStreamHandler(this)
    }

    override fun onDestroy() {
        networkMonitor.stopListening()
        DnsGuardForegroundService.snapshotListener = null
        bgExecutor.shutdown()
        super.onDestroy()
    }

    // MARK: - MethodChannel.MethodCallHandler

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "getNetworkSnapshot" -> {
                bgExecutor.execute {
                    val hasRoot = ensureRootChecked()
                    val fwActive = if (hasRoot) RootFirewallManager.isFirewallActive() else false
                    val snapshot = networkMonitor.collectSnapshot(
                        rootAvailable = hasRoot,
                        rootFirewallActive = fwActive,
                        foregroundGuardRunning = DnsGuardForegroundService.isRunning,
                    )
                    mainHandler.post { result.success(snapshot) }
                }
            }

            "startGuardService" -> {
                requestNotificationPermissionIfNeeded()
                val alertDrop = call.argument<Boolean>("alertOnVpnDrop") ?: true
                val alertDns = call.argument<Boolean>("alertOnDnsChange") ?: true
                val intent = Intent(this, DnsGuardForegroundService::class.java).apply {
                    putExtra(DnsGuardForegroundService.EXTRA_ALERT_ON_VPN_DROP, alertDrop)
                    putExtra(DnsGuardForegroundService.EXTRA_ALERT_ON_DNS_CHANGE, alertDns)
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    startForegroundService(intent)
                } else {
                    startService(intent)
                }
                emitSnapshotAsync()
                result.success(true)
            }

            "stopGuardService" -> {
                stopService(Intent(this, DnsGuardForegroundService::class.java))
                emitSnapshotAsync()
                result.success(true)
            }

            "applyIosEncryptedDns", "removeIosEncryptedDns" -> {
                result.success(
                    mapOf(
                        "success" to false,
                        "isEnabledInSystem" to false,
                        "message" to "NEDNSSettingsManager 仅适用于 iOS，Android 请使用系统「私人 DNS (DoT)」。"
                    )
                )
            }

            "openSystemDnsSettings" -> {
                val opened = startSettingsIntent(
                    Settings.ACTION_WIRELESS_SETTINGS,
                    Settings.ACTION_SETTINGS,
                )
                result.success(opened)
            }

            "openSystemVpnSettings" -> {
                val opened = startSettingsIntent(
                    Settings.ACTION_VPN_SETTINGS,
                    Settings.ACTION_WIRELESS_SETTINGS,
                    Settings.ACTION_SETTINGS,
                )
                result.success(opened)
            }

            "checkRootAccess" -> {
                bgExecutor.execute {
                    val hasRoot = RootFirewallManager.checkRootAccess()
                    rootAvailableCache = hasRoot
                    mainHandler.post { result.success(hasRoot) }
                }
            }

            "applyRootFirewall" -> {
                val enable = call.argument<Boolean>("enable") ?: false
                val blockIpv6 = call.argument<Boolean>("blockIpv6") ?: true
                val allowDot = call.argument<Boolean>("allowDot") ?: true
                bgExecutor.execute {
                    val res = RootFirewallManager.applyFirewall(
                        enable = enable,
                        blockIpv6 = blockIpv6,
                        allowDot = allowDot,
                    )
                    rootAvailableCache = RootFirewallManager.checkRootAccess()
                    emitSnapshotAsync()
                    mainHandler.post { result.success(res) }
                }
            }

            "sendAlertNotification" -> {
                requestNotificationPermissionIfNeeded()
                val title = call.argument<String>("title") ?: "DNS 防泄漏告警"
                val body = call.argument<String>("body") ?: "检测到潜在 DNS 泄漏风险。"
                val critical = call.argument<Boolean>("critical") ?: true
                DnsGuardForegroundService.postAlertNotification(
                    context = applicationContext,
                    title = title,
                    body = body,
                    critical = critical,
                )
                result.success(true)
            }

            "loadSettingsJson" -> {
                val prefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                result.success(prefs.getString(KEY_SETTINGS_JSON, null))
            }

            "saveSettingsJson" -> {
                val json = call.argument<String>("json")
                if (json != null) {
                    val prefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                    prefs.edit().putString(KEY_SETTINGS_JSON, json).apply()
                    result.success(true)
                } else {
                    result.success(false)
                }
            }

            else -> result.notImplemented()
        }
    }

    // MARK: - EventChannel.StreamHandler

    override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
        eventSink = events
        networkMonitor.startListening { emitSnapshotAsync() }
        DnsGuardForegroundService.snapshotListener = { emitSnapshotAsync() }
        emitSnapshotAsync()
    }

    override fun onCancel(arguments: Any?) {
        eventSink = null
        DnsGuardForegroundService.snapshotListener = null
        networkMonitor.stopListening()
    }

    private fun ensureRootChecked(): Boolean {
        val cached = rootAvailableCache
        if (cached != null) return cached
        val checked = RootFirewallManager.checkRootAccess()
        rootAvailableCache = checked
        return checked
    }

    private fun emitSnapshotAsync() {
        if (eventSink == null) return
        bgExecutor.execute {
            val hasRoot = ensureRootChecked()
            val snapshot = networkMonitor.collectSnapshot(
                rootAvailable = hasRoot,
                rootFirewallActive = RootFirewallManager.getCachedActive(),
                foregroundGuardRunning = DnsGuardForegroundService.isRunning,
            ).toMutableMap()
            snapshot["eventType"] = "networkSnapshot"
            mainHandler.post {
                eventSink?.success(snapshot)
            }
        }
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQ_POST_NOTIFICATIONS)
            }
        }
    }

    private fun startSettingsIntent(vararg actions: String): Boolean {
        for (action in actions) {
            try {
                val intent = Intent(action).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                startActivity(intent)
                return true
            } catch (_: Exception) {
                // Try fallback settings action.
            }
        }
        return false
    }
}
