package com.vpndnsguard.vpn_dns_guard

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.IBinder

/**
 * Persistent foreground guard service on Android that keeps watching VPN &
 * Private DNS changes in the background and alerts the user immediately if
 * VPN drops or DNS configuration changes unexpectedly.
 */
class DnsGuardForegroundService : Service() {
    companion object {
        const val CHANNEL_STATUS = "vpn_dns_guard_status"
        const val CHANNEL_ALERTS = "vpn_dns_guard_alerts"
        const val STATUS_NOTIFICATION_ID = 1001
        const val EXTRA_ALERT_ON_VPN_DROP = "alert_on_vpn_drop"
        const val EXTRA_ALERT_ON_DNS_CHANGE = "alert_on_dns_change"

        @Volatile
        var isRunning: Boolean = false
            private set

        @Volatile
        var snapshotListener: ((Map<String, Any?>) -> Unit)? = null

        fun ensureNotificationChannels(context: Context) {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
            val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager

            val statusChannel = NotificationChannel(
                CHANNEL_STATUS,
                "VPN DNS 后台守护状态",
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = "常驻状态栏，显示当前 VPN 与加密 DNS 防护状态"
            }

            val alertChannel = NotificationChannel(
                CHANNEL_ALERTS,
                "DNS 泄漏与断线告警",
                NotificationManager.IMPORTANCE_HIGH,
            ).apply {
                description = "当 VPN 意外中断或检测到 DNS 异常变更时立即弹出提醒"
                enableVibration(true)
            }

            manager.createNotificationChannel(statusChannel)
            manager.createNotificationChannel(alertChannel)
        }

        fun postAlertNotification(
            context: Context,
            title: String,
            body: String,
            critical: Boolean = true,
        ) {
            ensureNotificationChannels(context)
            val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val launchIntent = context.packageManager.getLaunchIntentForPackage(context.packageName)
            val pendingIntent = if (launchIntent != null) {
                PendingIntent.getActivity(
                    context,
                    0,
                    launchIntent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
                )
            } else {
                null
            }

            val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                Notification.Builder(
                    context,
                    if (critical) CHANNEL_ALERTS else CHANNEL_STATUS,
                )
            } else {
                @Suppress("DEPRECATION")
                Notification.Builder(context)
            }

            builder
                .setContentTitle(title)
                .setContentText(body)
                .setStyle(Notification.BigTextStyle().bigText(body))
                .setSmallIcon(android.R.drawable.ic_dialog_alert)
                .setAutoCancel(true)
                .setContentIntent(pendingIntent)

            val id = (System.currentTimeMillis() % 100000).toInt() + 2000
            manager.notify(id, builder.build())
        }
    }

    private lateinit var networkMonitor: NetworkMonitor
    private var alertOnVpnDrop: Boolean = true
    private var alertOnDnsChange: Boolean = true
    private var lastVpnActive: Boolean? = null
    private var lastPrivateDnsActive: Boolean? = null
    private var lastDnsServers: List<String>? = null

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannels(this)
        networkMonitor = NetworkMonitor(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        alertOnVpnDrop = intent?.getBooleanExtra(EXTRA_ALERT_ON_VPN_DROP, true) ?: true
        alertOnDnsChange = intent?.getBooleanExtra(EXTRA_ALERT_ON_DNS_CHANGE, true) ?: true

        isRunning = true
        val initialSnapshot = collectCurrentSnapshot()
        startForeground(STATUS_NOTIFICATION_ID, buildStatusNotification(initialSnapshot))

        networkMonitor.startListening {
            handleNetworkUpdate()
        }
        handleNetworkUpdate()
        return START_STICKY
    }

    override fun onDestroy() {
        isRunning = false
        networkMonitor.stopListening()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun collectCurrentSnapshot(): Map<String, Any?> {
        return networkMonitor.collectSnapshot(
            rootAvailable = false,
            rootFirewallActive = RootFirewallManager.getCachedActive(),
            foregroundGuardRunning = isRunning,
        )
    }

    private fun handleNetworkUpdate() {
        val snapshot = collectCurrentSnapshot()
        val vpnNow = snapshot["vpnActive"] == true
        val privateDnsNow = snapshot["privateDnsActive"] == true
        @Suppress("UNCHECKED_CAST")
        val dnsServersNow = (snapshot["systemDnsServers"] as? List<String>) ?: emptyList()

        if (alertOnVpnDrop && lastVpnActive == true && !vpnNow) {
            postAlertNotification(
                context = this,
                title = "⚠️ VPN 隧道已断开",
                body = if (privateDnsNow) {
                    "检测到 VPN 中断！当前系统私人 DNS 仍在保护解析，但请尽快重连 VPN。"
                } else {
                    "检测到 VPN 中断且未启用私人 DNS，当前 DNS 查询可能正在向本地运营商泄漏！"
                },
                critical = true,
            )
        }

        if (alertOnDnsChange) {
            if (lastPrivateDnsActive == true && !privateDnsNow) {
                postAlertNotification(
                    context = this,
                    title = "⚠️ 私人 DNS 已关闭",
                    body = "系统加密 DNS (DoT) 已被关闭，建议立即检查网络与 DNS 防泄漏状态。",
                    critical = true,
                )
            } else if (lastDnsServers != null &&
                dnsServersNow.isNotEmpty() &&
                lastDnsServers != dnsServersNow &&
                !privateDnsNow
            ) {
                postAlertNotification(
                    context = this,
                    title = "系统 DNS 服务器已变更",
                    body = "当前系统 DNS 变更为：${dnsServersNow.joinToString(", ")}，建议运行一次泄漏检测。",
                    critical = false,
                )
            }
        }

        lastVpnActive = vpnNow
        lastPrivateDnsActive = privateDnsNow
        lastDnsServers = dnsServersNow

        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        manager.notify(STATUS_NOTIFICATION_ID, buildStatusNotification(snapshot))

        snapshotListener?.invoke(snapshot)
    }

    private fun buildStatusNotification(snapshot: Map<String, Any?>): Notification {
        val vpnActive = snapshot["vpnActive"] == true
        val privateDnsActive = snapshot["privateDnsActive"] == true
        val firewallActive = snapshot["rootFirewallActive"] == true

        val title = when {
            vpnActive && (privateDnsActive || firewallActive) -> "VPN DNS 卫士 · 强防护运行中"
            vpnActive -> "VPN 已连接 · 建议开启私人 DNS"
            privateDnsActive -> "VPN 未连接 · 仅加密 DNS 保护中"
            else -> "⚠️ VPN 未连接 · 存在 DNS 泄漏风险"
        }

        val details = buildList {
            add(if (vpnActive) "VPN: 已连接" else "VPN: 未连接")
            add(if (privateDnsActive) "私人 DNS: 已开启" else "私人 DNS: 未开启")
            if (firewallActive) add("Root 防火墙: 已拦截")
        }.joinToString(" · ")

        val launchIntent = packageManager.getLaunchIntentForPackage(packageName)
        val pendingIntent = if (launchIntent != null) {
            PendingIntent.getActivity(
                this,
                0,
                launchIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
        } else {
            null
        }

        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_STATUS)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }

        return builder
            .setContentTitle(title)
            .setContentText(details)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)
            .setContentIntent(pendingIntent)
            .build()
    }
}
