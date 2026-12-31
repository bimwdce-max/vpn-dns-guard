# VPN DNS Guard (Android / iOS 伴随式 VPN 防 DNS 泄漏卫士)

基于 **Flutter (Dart)** + **iOS 原生 Swift (`NetworkExtension`)** + **Android 原生 Kotlin (`ConnectivityManager` / `ForegroundService` / 可选 Root `iptables`)** 构建的移动端伴随式 VPN 防 DNS 泄漏应用。无需替换你现有的 VPN 客户端即可运行。

## 核心功能

1. **多子域主动 DNS + IPv6 泄漏检测引擎 (`lib/core/engine/`)**
   - 自动探测当前公网 IPv4 / IPv6 出口及其国家 / ASN / ISP 信息。
   - 发起多组随机子域 OS 级解析探测，捕获真实处理请求的递归 DNS 服务器列表，并与 VPN 出口归属地和已知零日志加密 DNS 提供商交叉比对。
   - 自动检测双栈 **IPv6 旁路泄漏**、**局域网路由器 DNS 暴露** 与 **DoH 通道连通性/延迟**，给出 0–100 安全评分与平台定制修复建议。
2. **iOS 系统级加密 DNS (`ios/Runner/DnsGuardPlugin.swift`)**
   - 调用 iOS 14+ 官方 **`NEDNSSettingsManager`** 写入系统级 **DoH / DoT** 配置（支持 Cloudflare、Quad9、Mullvad、AdGuard、Google 及自定义节点）。
   - **可与第三方 VPN 并存**：不占用 VPN 槽位，防止 VPN 断线或分流时明文 DNS 泄漏给本地运营商。
   - 内置 `NWPathMonitor` + `CFNetworkCopySystemProxySettings` + `getifaddrs` 实时监听 VPN 隧道中断并推送告警通知。
3. **Android 伴随式守护与防泄漏加固 (`android/app/src/main/kotlin/.../`)**
   - **后台常驻前台服务 (`DnsGuardForegroundService`)**：持续监听 `ConnectivityManager.NetworkCallback`，在 VPN 意外中断、系统私人 DNS 关闭或系统 DNS 发生变更时立即推送高优先级告警通知。
   - **无 Root 最佳实践引导**：一键复制 DoT 主机名并跳转 Android 系统「私人 DNS (Private DNS)」设置；一键跳转系统「VPN 设置」开启 **「始终开启的 VPN」+「阻断未通过 VPN 的连接」**。
   - **可选 Root 硬拦截 (`RootFirewallManager`)**：针对已 Root 设备，通过独立 `VPN_DNS_GUARD` 链下发 `iptables` / `ip6tables` 规则，内核级丢弃所有非 VPN 虚拟网卡（`tun+`/`wg+`/`ppp+`/`tailscale+`）的明文 DNS (53) 及可选非 VPN IPv6 流量，关闭时原子清理不污染系统规则。

## 运行与测试

```bash
# 运行静态分析
flutter analyze

# 运行全部单元测试与 Widget 集成测试
flutter test

# 在已连接的真机/模拟器上运行
flutter run
```

## iOS 真机签名与权限说明

iOS 上使用 `NEDNSSettingsManager` 需要 Apple Developer 账号并开启 **Network Extensions** 能力：

1. 使用 Xcode 打开 `ios/Runner.xcworkspace`。
2. 选中 `Runner` Target → **Signing & Capabilities** → 选择你的 Apple Developer Team，并修改唯一的 `Bundle Identifier`。
3. 点击 **+ Capability** → 添加 **Network Extensions**，勾选 **DNS Settings**（项目中已附带 `ios/Runner/Runner.entitlements` 模板）。
4. 运行到 iPhone 后，在 App 内点击「写入系统加密 DNS」，然后前往手机 **设置 → 通用 → VPN 与设备管理 → DNS** 勾选 **VPN DNS Guard** 即可生效。

## Android 运行说明

1. 直接执行 `flutter run` 或 `flutter build apk --release` 打包安装。
2. 首次开启「后台断线与 DNS 变更守护」时请允许通知权限（Android 13+ `POST_NOTIFICATIONS`）。
3. **非 Root 推荐配置**：在「防护配置」中点击「配置私人 DNS」填入加密主机名，并点击「VPN 断网保护」为你正在使用的 VPN 开启「始终开启」和「阻断未通过 VPN 的连接」。
4. **Root 设备**：可在「防护配置 → 高级：Android Root iptables 硬拦截」中直接开启内核级非 VPN 53 端口与 IPv6 阻断。
