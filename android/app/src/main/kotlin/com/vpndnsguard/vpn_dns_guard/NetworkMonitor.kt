package com.vpndnsguard.vpn_dns_guard

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import java.net.Inet6Address

/**
 * Collects live Android VPN, transport, system DNS, Private DNS (DoT), and IPv6
 * telemetry using ConnectivityManager + NetworkCallback.
 */
class NetworkMonitor(private val context: Context) {
    private val connectivityManager: ConnectivityManager =
        context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

    private var callback: ConnectivityManager.NetworkCallback? = null

    fun collectSnapshot(
        rootAvailable: Boolean,
        rootFirewallActive: Boolean,
        foregroundGuardRunning: Boolean,
    ): Map<String, Any?> {
        val vpnInterfaces = linkedSetOf<String>()
        val transports = linkedSetOf<String>()
        val dnsServers = linkedSetOf<String>()
        val globalIpv6 = linkedSetOf<String>()
        var vpnActive = false
        var privateDnsActive = false
        var privateDnsServerName: String? = null

        val activeNetwork = connectivityManager.activeNetwork
        val allNetworks = try {
            @Suppress("DEPRECATION")
            connectivityManager.allNetworks.toList()
        } catch (_: Exception) {
            listOfNotNull(activeNetwork)
        }

        val inspected = if (activeNetwork != null && !allNetworks.contains(activeNetwork)) {
            allNetworks + activeNetwork
        } else {
            allNetworks
        }

        for (network in inspected) {
            val caps = connectivityManager.getNetworkCapabilities(network) ?: continue
            val props = connectivityManager.getLinkProperties(network)

            val isVpn = caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            if (isVpn) {
                vpnActive = true
                transports.add("vpn")
                props?.interfaceName?.takeIf { it.isNotBlank() }?.let { vpnInterfaces.add(it) }
            }
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                transports.add("wifi")
            }
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) {
                transports.add("cellular")
            }
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) {
                transports.add("ethernet")
            }

            if (props != null) {
                extractLinkTelemetry(
                    props = props,
                    isActiveOrVpn = (network == activeNetwork || isVpn),
                    dnsServers = dnsServers,
                    globalIpv6 = globalIpv6,
                    onPrivateDns = { active, serverName ->
                        if (active) {
                            privateDnsActive = true
                            if (!serverName.isNullOrBlank()) {
                                privateDnsServerName = serverName
                            }
                        }
                    },
                )
            }
        }

        return mapOf(
            "platform" to "android",
            "vpnActive" to vpnActive,
            "vpnInterfaces" to vpnInterfaces.toList(),
            "transportTypes" to transports.toList(),
            "systemDnsServers" to dnsServers.toList(),
            "privateDnsActive" to privateDnsActive,
            "privateDnsServerName" to (privateDnsServerName ?: ""),
            "hasIpv6" to globalIpv6.isNotEmpty(),
            "localIpv6Addresses" to globalIpv6.toList(),
            "rootAvailable" to rootAvailable,
            "rootFirewallActive" to rootFirewallActive,
            "foregroundGuardRunning" to foregroundGuardRunning,
            "timestampMs" to System.currentTimeMillis(),
        )
    }

    private fun extractLinkTelemetry(
        props: LinkProperties,
        isActiveOrVpn: Boolean,
        dnsServers: MutableSet<String>,
        globalIpv6: MutableSet<String>,
        onPrivateDns: (Boolean, String?) -> Unit,
    ) {
        if (isActiveOrVpn) {
            for (addr in props.dnsServers) {
                addr.hostAddress?.substringBefore('%')?.takeIf { it.isNotBlank() }?.let {
                    dnsServers.add(it)
                }
            }
        }

        for (linkAddr in props.linkAddresses) {
            val inet = linkAddr.address
            if (inet is Inet6Address && !inet.isLinkLocalAddress && !inet.isLoopbackAddress) {
                inet.hostAddress?.substringBefore('%')?.takeIf { it.isNotBlank() }?.let {
                    globalIpv6.add(it)
                }
            }
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val active = props.isPrivateDnsActive
            val serverName = props.privateDnsServerName
            onPrivateDns(active, serverName)
        }
    }

    fun startListening(onNetworkChanged: () -> Unit) {
        if (callback != null) return
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) = onNetworkChanged()
            override fun onLost(network: Network) = onNetworkChanged()
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) =
                onNetworkChanged()
            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) =
                onNetworkChanged()
        }

        val request = NetworkRequest.Builder()
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()

        try {
            connectivityManager.registerNetworkCallback(request, cb)
            callback = cb
        } catch (_: Exception) {
            // Fallback for OEM ROMs restricting broad network callbacks.
            try {
                connectivityManager.registerDefaultNetworkCallback(cb)
                callback = cb
            } catch (_: Exception) {
                // Ignore if permission is missing.
            }
        }
    }

    fun stopListening() {
        val cb = callback ?: return
        callback = null
        try {
            connectivityManager.unregisterNetworkCallback(cb)
        } catch (_: Exception) {
            // Already unregistered.
        }
    }
}
