import CFNetwork
import Darwin
import Flutter
import Network
import NetworkExtension
import UIKit
import UserNotifications

/// Native iOS companion bridge providing:
/// 1. System-wide encrypted DNS (DoH / DoT) via NEDNSSettingsManager (iOS 14+),
///    which runs alongside third-party VPN apps.
/// 2. Real-time VPN interface & network path monitoring via NWPathMonitor +
///    CFNetworkCopySystemProxySettings + getifaddrs.
/// 3. Local security alert notifications for VPN drops and DNS leak detections.
final class DnsGuardPlugin: NSObject, FlutterPlugin, FlutterStreamHandler {
  private static let controlChannelName = "com.vpndnsguard/control"
  private static let eventsChannelName = "com.vpndnsguard/events"
  private static let settingsStorageKey = "com.vpndnsguard.settings_json"

  private var eventSink: FlutterEventSink?
  private var pathMonitor: NWPathMonitor?
  private let monitorQueue = DispatchQueue(label: "com.vpndnsguard.network.monitor")
  private var isGuardActive = false
  private var lastVpnActive: Bool?
  private var alertOnVpnDrop = true
  private var lastTransports: [String] = []

  static func register(with registrar: FlutterPluginRegistrar) {
    let instance = DnsGuardPlugin()
    let methodChannel = FlutterMethodChannel(
      name: controlChannelName,
      binaryMessenger: registrar.messenger()
    )
    registrar.addMethodCallDelegate(instance, channel: methodChannel)

    let eventChannel = FlutterEventChannel(
      name: eventsChannelName,
      binaryMessenger: registrar.messenger()
    )
    eventChannel.setStreamHandler(instance)
  }

  // MARK: - FlutterPlugin

  func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    switch call.method {
    case "getNetworkSnapshot":
      collectNetworkSnapshot { snapshot in
        DispatchQueue.main.async {
          result(snapshot)
        }
      }

    case "startGuardService":
      if let args = call.arguments as? [String: Any],
         let dropAlert = args["alertOnVpnDrop"] as? Bool {
        alertOnVpnDrop = dropAlert
      }
      isGuardActive = true
      requestNotificationPermissionIfNeeded()
      startMonitoringIfNeeded()
      emitCurrentSnapshot()
      result(true)

    case "stopGuardService":
      isGuardActive = false
      emitCurrentSnapshot()
      result(true)

    case "applyIosEncryptedDns":
      guard let args = call.arguments as? [String: Any] else {
        result(FlutterError(code: "INVALID_ARGS", message: "缺少加密 DNS 参数", details: nil))
        return
      }
      applyEncryptedDnsSettings(args: args, result: result)

    case "removeIosEncryptedDns":
      removeEncryptedDnsSettings(result: result)

    case "openSystemDnsSettings", "openSystemVpnSettings":
      DispatchQueue.main.async {
        if let url = URL(string: UIApplication.openSettingsURLString),
           UIApplication.shared.canOpenURL(url) {
          UIApplication.shared.open(url, options: [:]) { opened in
            result(opened)
          }
        } else {
          result(false)
        }
      }

    case "checkRootAccess":
      result(false)

    case "applyRootFirewall":
      result([
        "success": false,
        "active": false,
        "message": "iOS 沙盒不支持 iptables 防火墙，请使用系统级加密 DNS (NEDNSSettingsManager)。"
      ])

    case "sendAlertNotification":
      guard let args = call.arguments as? [String: Any] else {
        result(false)
        return
      }
      let title = args["title"] as? String ?? "DNS 防泄漏告警"
      let body = args["body"] as? String ?? "检测到网络状态变化，请检查 VPN 连接。"
      let critical = args["critical"] as? Bool ?? true
      postLocalNotification(title: title, body: body, critical: critical)
      result(true)

    case "loadSettingsJson":
      result(UserDefaults.standard.string(forKey: Self.settingsStorageKey))

    case "saveSettingsJson":
      if let args = call.arguments as? [String: Any],
         let json = args["json"] as? String {
        UserDefaults.standard.set(json, forKey: Self.settingsStorageKey)
        result(true)
      } else {
        result(false)
      }

    default:
      result(FlutterMethodNotImplemented)
    }
  }

  // MARK: - FlutterStreamHandler

  func onListen(withArguments arguments: Any?, eventSink events: @escaping FlutterEventSink) -> FlutterError? {
    self.eventSink = events
    startMonitoringIfNeeded()
    emitCurrentSnapshot()
    return nil
  }

  func onCancel(withArguments arguments: Any?) -> FlutterError? {
    self.eventSink = nil
    if !isGuardActive {
      stopMonitoring()
    }
    return nil
  }

  // MARK: - Network & VPN Monitoring

  private func startMonitoringIfNeeded() {
    guard pathMonitor == nil else { return }
    let monitor = NWPathMonitor()
    monitor.pathUpdateHandler = { [weak self] path in
      guard let self = self else { return }
      var transports: [String] = []
      if path.usesInterfaceType(.wifi) { transports.append("wifi") }
      if path.usesInterfaceType(.cellular) { transports.append("cellular") }
      if path.usesInterfaceType(.wiredEthernet) { transports.append("ethernet") }
      if path.usesInterfaceType(.other) { transports.append("other") }
      self.lastTransports = transports
      self.emitCurrentSnapshot()
    }
    monitor.start(queue: monitorQueue)
    pathMonitor = monitor
  }

  private func stopMonitoring() {
    pathMonitor?.cancel()
    pathMonitor = nil
  }

  private func emitCurrentSnapshot() {
    collectNetworkSnapshot { [weak self] snapshot in
      guard let self = self else { return }
      let vpnNow = snapshot["vpnActive"] as? Bool ?? false
      if self.isGuardActive && self.alertOnVpnDrop && self.lastVpnActive == true && !vpnNow {
        self.postLocalNotification(
          title: "VPN 连接已断开",
          body: "检测到 VPN 隧道中断，当前可能存在 DNS 泄漏风险，请确认系统加密 DNS 已启用。",
          critical: true
        )
      }
      self.lastVpnActive = vpnNow

      DispatchQueue.main.async {
        var payload = snapshot
        payload["eventType"] = "networkSnapshot"
        self.eventSink?(payload)
      }
    }
  }

  private func collectNetworkSnapshot(completion: @escaping ([String: Any]) -> Void) {
    let ifaceInfo = inspectNetworkInterfaces()
    var transports = lastTransports
    if ifaceInfo.vpnActive && !transports.contains("vpn") {
      transports.insert("vpn", at: 0)
    }

    if #available(iOS 14.0, *) {
      let manager = NEDNSSettingsManager.shared()
      manager.loadFromPreferences { _ in
        var serverName = ""
        if let doh = manager.dnsSettings as? NEDNSOverHTTPSSettings {
          serverName = doh.serverURL?.absoluteString ?? ""
        } else if let dot = manager.dnsSettings as? NEDNSOverTLSSettings {
          serverName = dot.serverName ?? ""
        }

        var systemDns: [String] = []
        if let configured = manager.dnsSettings?.servers, !configured.isEmpty {
          systemDns = configured
        }

        let snapshot: [String: Any] = [
          "platform": "ios",
          "vpnActive": ifaceInfo.vpnActive,
          "vpnInterfaces": ifaceInfo.vpnInterfaces,
          "transportTypes": transports,
          "systemDnsServers": systemDns,
          "privateDnsActive": manager.isEnabled,
          "privateDnsServerName": serverName,
          "hasIpv6": !ifaceInfo.globalIpv6Addresses.isEmpty,
          "localIpv6Addresses": ifaceInfo.globalIpv6Addresses,
          "rootAvailable": false,
          "rootFirewallActive": false,
          "foregroundGuardRunning": self.isGuardActive,
          "timestampMs": Int(Date().timeIntervalSince1970 * 1000),
        ]
        completion(snapshot)
      }
    } else {
      let snapshot: [String: Any] = [
        "platform": "ios",
        "vpnActive": ifaceInfo.vpnActive,
        "vpnInterfaces": ifaceInfo.vpnInterfaces,
        "transportTypes": transports,
        "systemDnsServers": [],
        "privateDnsActive": false,
        "privateDnsServerName": "",
        "hasIpv6": !ifaceInfo.globalIpv6Addresses.isEmpty,
        "localIpv6Addresses": ifaceInfo.globalIpv6Addresses,
        "rootAvailable": false,
        "rootFirewallActive": false,
        "foregroundGuardRunning": isGuardActive,
        "timestampMs": Int(Date().timeIntervalSince1970 * 1000),
      ]
      completion(snapshot)
    }
  }

  /// Detects active VPN interfaces using both CFNetworkCopySystemProxySettings (__SCOPED__)
  /// and POSIX getifaddrs (ignoring internal link-local-only utun interfaces).
  private func inspectNetworkInterfaces() -> (vpnActive: Bool, vpnInterfaces: [String], globalIpv6Addresses: [String]) {
    var vpnSet = Set<String>()
    var globalIpv6 = Set<String>()

    // 1. Scoped proxy keys (reliable indicator of system-routed VPN interfaces on iOS)
    if let proxySettings = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any],
       let scoped = proxySettings["__SCOPED__"] as? [String: Any] {
      for key in scoped.keys {
        if isVpnInterfaceName(key) {
          vpnSet.insert(key)
        }
      }
    }

    // 2. Active POSIX interfaces via getifaddrs
    var ifaddrPointer: UnsafeMutablePointer<ifaddrs>?
    if getifaddrs(&ifaddrPointer) == 0, let firstAddr = ifaddrPointer {
      defer { freeifaddrs(firstAddr) }
      var ptr: UnsafeMutablePointer<ifaddrs>? = firstAddr
      while let current = ptr {
        let iface = current.pointee
        let flags = Int32(iface.ifa_flags)
        let isUp = (flags & IFF_UP) != 0 && (flags & IFF_RUNNING) != 0
        if isUp, let addr = iface.ifa_addr {
          let family = addr.pointee.sa_family
          let name = String(cString: iface.ifa_name)
          if family == UInt8(AF_INET) || family == UInt8(AF_INET6) {
            var hostBuffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            let result = getnameinfo(
              addr,
              socklen_t(addr.pointee.sa_len),
              &hostBuffer,
              socklen_t(hostBuffer.count),
              nil,
              0,
              NI_NUMERICHOST
            )
            if result == 0 {
              let ip = String(cString: hostBuffer).components(separatedBy: "%").first ?? ""
              if family == UInt8(AF_INET6),
                 !ip.isEmpty,
                 !ip.lowercased().hasPrefix("fe80:"),
                 ip != "::1" {
                globalIpv6.insert(ip)
              }
              if isVpnInterfaceName(name) {
                let isLinkLocal = ip.lowercased().hasPrefix("fe80:")
                if !ip.isEmpty && !isLinkLocal {
                  vpnSet.insert(name)
                }
              }
            }
          }
        }
        ptr = iface.ifa_next
      }
    }

    let sortedVpn = vpnSet.sorted()
    return (vpnActive: !sortedVpn.isEmpty, vpnInterfaces: sortedVpn, globalIpv6Addresses: globalIpv6.sorted())
  }

  private func isVpnInterfaceName(_ name: String) -> Bool {
    let lower = name.lowercased()
    return lower.hasPrefix("utun") ||
      lower.hasPrefix("ipsec") ||
      lower.hasPrefix("ppp") ||
      lower.hasPrefix("tun") ||
      lower.hasPrefix("tap") ||
      lower.hasPrefix("wg")
  }

  // MARK: - iOS System Encrypted DNS (NEDNSSettingsManager)

  private func applyEncryptedDnsSettings(args: [String: Any], result: @escaping FlutterResult) {
    guard #available(iOS 14.0, *) else {
      result([
        "success": false,
        "isEnabledInSystem": false,
        "message": "系统级加密 DNS 需要 iOS 14.0 及以上版本。"
      ])
      return
    }

    let proto = (args["protocol"] as? String ?? "doh").lowercased()
    let dohUrlStr = args["dohUrl"] as? String ?? ""
    let dotHost = args["dotHostname"] as? String ?? ""
    let bootstrapIps = args["bootstrapIps"] as? [String] ?? []
    let onDemandMode = args["onDemandMode"] as? String ?? "always"

    let manager = NEDNSSettingsManager.shared()
    manager.loadFromPreferences { [weak self] loadError in
      if let loadError = loadError {
        DispatchQueue.main.async {
          result([
            "success": false,
            "isEnabledInSystem": false,
            "message": "读取系统 DNS 偏好失败：\(loadError.localizedDescription)（请确认已在 Xcode 中启用 Network Extensions → DNS Settings 权限）"
          ])
        }
        return
      }

      if proto == "dot" {
        let dotSettings = NEDNSOverTLSSettings(servers: bootstrapIps)
        dotSettings.serverName = dotHost
        manager.dnsSettings = dotSettings
      } else {
        guard let url = URL(string: dohUrlStr), url.scheme == "https" else {
          DispatchQueue.main.async {
            result([
              "success": false,
              "isEnabledInSystem": false,
              "message": "无效的 DoH URL，必须为 https:// 开头。"
            ])
          }
          return
        }
        let dohSettings = NEDNSOverHTTPSSettings(servers: bootstrapIps)
        dohSettings.serverURL = url
        manager.dnsSettings = dohSettings
      }

      let connectRule = NEOnDemandRuleConnect()
      connectRule.interfaceTypeMatch = (onDemandMode == "wifiOnly") ? .wiFi : .any
      manager.onDemandRules = [connectRule]

      manager.saveToPreferences { saveError in
        DispatchQueue.main.async {
          if let saveError = saveError {
            result([
              "success": false,
              "isEnabledInSystem": false,
              "message": "保存系统加密 DNS 配置失败：\(saveError.localizedDescription)"
            ])
            return
          }

          manager.loadFromPreferences { _ in
            let enabledNow = manager.isEnabled
            self?.emitCurrentSnapshot()
            DispatchQueue.main.async {
              result([
                "success": true,
                "isEnabledInSystem": enabledNow,
                "message": enabledNow
                  ? "系统级加密 DNS 已保存并生效！"
                  : "配置已写入系统！请前往「设置 → 通用 → VPN 与设备管理 → DNS」选中本应用以正式启用。"
              ])
            }
          }
        }
      }
    }
  }

  private func removeEncryptedDnsSettings(result: @escaping FlutterResult) {
    guard #available(iOS 14.0, *) else {
      result(["success": false, "message": "需要 iOS 14.0 及以上版本。"])
      return
    }
    let manager = NEDNSSettingsManager.shared()
    manager.removeFromPreferences { [weak self] error in
      self?.emitCurrentSnapshot()
      DispatchQueue.main.async {
        if let error = error {
          result([
            "success": false,
            "message": "移除系统 DNS 配置失败：\(error.localizedDescription)"
          ])
        } else {
          result([
            "success": true,
            "message": "已移除本应用的系统级加密 DNS 配置。"
          ])
        }
      }
    }
  }

  // MARK: - Local Notifications

  private func requestNotificationPermissionIfNeeded() {
    UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge]) { _, _ in }
  }

  private func postLocalNotification(title: String, body: String, critical: Bool) {
    let content = UNMutableNotificationContent()
    content.title = title
    content.body = body
    content.sound = .default
    if #available(iOS 15.0, *), critical {
      content.interruptionLevel = .timeSensitive
    }

    let request = UNNotificationRequest(
      identifier: "com.vpndnsguard.alert.\(Int(Date().timeIntervalSince1970))",
      content: content,
      trigger: nil
    )
    UNUserNotificationCenter.current().add(request, withCompletionHandler: nil)
  }
}
