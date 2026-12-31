package com.vpndnsguard.vpn_dns_guard

import java.util.concurrent.TimeUnit

/**
 * Optional Root-only companion DNS Kill-Switch for Android.
 *
 * Uses a dedicated custom chain [CHAIN_NAME] in iptables/ip6tables so rules
 * are isolated, idempotent, and cleanly removable without disturbing other
 * firewall or VPN rules.
 */
object RootFirewallManager {
    private const val CHAIN_NAME = "VPN_DNS_GUARD"
    private val vpnInterfacePrefixes = listOf("tun+", "wg+", "ppp+", "tailscale+", "utun+")

    @Volatile
    private var cachedActive: Boolean = false

    fun checkRootAccess(): Boolean {
        val result = runSuCommand("id")
        return result.exitCode == 0 && result.stdout.contains("uid=0")
    }

    fun isFirewallActive(): Boolean {
        if (!checkRootAccess()) {
            cachedActive = false
            return false
        }
        val check = runSuCommand("iptables -C OUTPUT -j $CHAIN_NAME 2>/dev/null && echo ACTIVE")
        cachedActive = check.exitCode == 0 && check.stdout.contains("ACTIVE")
        return cachedActive
    }

    fun getCachedActive(): Boolean = cachedActive

    fun applyFirewall(
        enable: Boolean,
        blockIpv6: Boolean,
        allowDot: Boolean,
    ): Map<String, Any> {
        if (!checkRootAccess()) {
            cachedActive = false
            return mapOf(
                "success" to false,
                "active" to false,
                "message" to "未检测到 Root (su) 权限。非 Root 设备请使用「Android 私人 DNS + 阻断无 VPN 连接」方案。"
            )
        }

        return if (enable) {
            enableRules(blockIpv6 = blockIpv6, allowDot = allowDot)
        } else {
            disableRules()
        }
    }

    private fun enableRules(blockIpv6: Boolean, allowDot: Boolean): Map<String, Any> {
        val script = buildString {
            // IPv4 chain setup (idempotent)
            appendLine("iptables -N $CHAIN_NAME 2>/dev/null || true")
            appendLine("iptables -F $CHAIN_NAME")
            appendLine("iptables -A $CHAIN_NAME -o lo -j RETURN")
            for (iface in vpnInterfacePrefixes) {
                appendLine("iptables -A $CHAIN_NAME -o $iface -j RETURN")
            }
            // Drop all non-VPN plaintext DNS (UDP/TCP 53)
            appendLine("iptables -A $CHAIN_NAME -p udp --dport 53 -j DROP")
            appendLine("iptables -A $CHAIN_NAME -p tcp --dport 53 -j DROP")
            if (!allowDot) {
                appendLine("iptables -A $CHAIN_NAME -p tcp --dport 853 -j DROP")
            }
            appendLine("iptables -C OUTPUT -j $CHAIN_NAME 2>/dev/null || iptables -I OUTPUT 1 -j $CHAIN_NAME")

            // IPv6 chain setup (best-effort if kernel supports ip6tables)
            appendLine("if command -v ip6tables >/dev/null 2>&1; then")
            appendLine("  ip6tables -N $CHAIN_NAME 2>/dev/null || true")
            appendLine("  ip6tables -F $CHAIN_NAME")
            appendLine("  ip6tables -A $CHAIN_NAME -o lo -j RETURN")
            for (iface in vpnInterfacePrefixes) {
                appendLine("  ip6tables -A $CHAIN_NAME -o $iface -j RETURN")
            }
            if (blockIpv6) {
                appendLine("  ip6tables -A $CHAIN_NAME -j DROP")
            } else {
                appendLine("  ip6tables -A $CHAIN_NAME -p udp --dport 53 -j DROP")
                appendLine("  ip6tables -A $CHAIN_NAME -p tcp --dport 53 -j DROP")
                if (!allowDot) {
                    appendLine("  ip6tables -A $CHAIN_NAME -p tcp --dport 853 -j DROP")
                }
            }
            appendLine("  ip6tables -C OUTPUT -j $CHAIN_NAME 2>/dev/null || ip6tables -I OUTPUT 1 -j $CHAIN_NAME")
            appendLine("fi")
        }

        val res = runSuCommand(script)
        val ok = res.exitCode == 0
        cachedActive = ok
        return mapOf(
            "success" to ok,
            "active" to ok,
            "message" to if (ok) {
                "Root iptables 防泄漏规则已生效：非 VPN 网卡的明文 DNS (53)${if (blockIpv6) " 与非 VPN IPv6" else ""} 已硬阻断。"
            } else {
                "下发 iptables 规则失败：${res.stderr.ifBlank { "退出码 ${res.exitCode}" }}"
            }
        )
    }

    private fun disableRules(): Map<String, Any> {
        val script = buildString {
            appendLine("while iptables -C OUTPUT -j $CHAIN_NAME 2>/dev/null; do iptables -D OUTPUT -j $CHAIN_NAME; done")
            appendLine("iptables -F $CHAIN_NAME 2>/dev/null || true")
            appendLine("iptables -X $CHAIN_NAME 2>/dev/null || true")
            appendLine("if command -v ip6tables >/dev/null 2>&1; then")
            appendLine("  while ip6tables -C OUTPUT -j $CHAIN_NAME 2>/dev/null; do ip6tables -D OUTPUT -j $CHAIN_NAME; done")
            appendLine("  ip6tables -F $CHAIN_NAME 2>/dev/null || true")
            appendLine("  ip6tables -X $CHAIN_NAME 2>/dev/null || true")
            appendLine("fi")
        }

        val res = runSuCommand(script)
        val ok = res.exitCode == 0
        if (ok) cachedActive = false
        return mapOf(
            "success" to ok,
            "active" to cachedActive,
            "message" to if (ok) {
                "已清理 VPN_DNS_GUARD 防火墙链并恢复默认网络规则。"
            } else {
                "清理 iptables 规则失败：${res.stderr.ifBlank { "退出码 ${res.exitCode}" }}"
            }
        )
    }

    private data class CommandResult(val exitCode: Int, val stdout: String, val stderr: String)

    private fun runSuCommand(command: String): CommandResult {
        return try {
            val process = ProcessBuilder("su", "-c", command).start()
            val finished = process.waitFor(5, TimeUnit.SECONDS)
            if (!finished) {
                process.destroyForcibly()
                return CommandResult(-1, "", "执行超时")
            }
            val stdout = process.inputStream.bufferedReader().readText().trim()
            val stderr = process.errorStream.bufferedReader().readText().trim()
            CommandResult(process.exitValue(), stdout, stderr)
        } catch (e: Exception) {
            CommandResult(-1, "", e.message ?: "无法调用 su")
        }
    }
}
