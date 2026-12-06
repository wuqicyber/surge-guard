import Darwin
import Foundation
import SurgeGuardCore

func vifLockdownTests() throws {
    try vifLockdownModelTests()
    try liveRoutingTableCrossCheckTests()
    try quadrantRouteOwnershipTests()
    try surgeProxyProtocolTests()
    try persistentUDPTests()
    try gateVIFLockdownPolicyTests()
    try kernelTaskEgressTests()
    try independentUnlockActionTests()
}

private func vifLockdownModelTests() throws {
    let absent = VIFLockdownStatus(ipv4Lower: false, ipv4Upper: false, ipv6Lower: false, ipv6Upper: false)
    let active = VIFLockdownStatus(ipv4Lower: true, ipv4Upper: true, ipv6Lower: true, ipv6Upper: true)
    try check(absent.state == .absent && !absent.anyInstalled && !absent.fullyActive,
              "All-false VIF Lockdown status was not absent")
    try check(active.state == .active && active.anyInstalled && active.fullyActive,
              "All-true VIF Lockdown status was not active")
    for mask in 1..<15 {
        let partial = VIFLockdownStatus(ipv4Lower: mask & 1 != 0, ipv4Upper: mask & 2 != 0,
                                        ipv6Lower: mask & 4 != 0, ipv6Upper: mask & 8 != 0)
        try check(partial.state == .partial && partial.anyInstalled && !partial.fullyActive,
                  "Partial VIF Lockdown mask \(mask) was not classified as partial")
    }
    try check(RoutingTable.isGuardRoute(RouteLookupResult(interface: "lo0", flags: RTF_UP | RTF_REJECT, maskPrefixLength: 1)),
              "Valid /1 lo0 reject guard route was rejected")
    for nonGuard in [
        nil,
        RouteLookupResult(interface: "lo0", flags: RTF_UP | RTF_REJECT, maskPrefixLength: 0),
        RouteLookupResult(interface: "lo0", flags: RTF_UP | RTF_REJECT, maskPrefixLength: 2),
        RouteLookupResult(interface: "lo0", flags: RTF_UP | RTF_REJECT, maskPrefixLength: nil),
        RouteLookupResult(interface: "utun11", flags: RTF_UP | RTF_REJECT, maskPrefixLength: 1),
        RouteLookupResult(interface: "lo0", flags: RTF_UP | RTF_BLACKHOLE, maskPrefixLength: 1),
        RouteLookupResult(interface: "lo0", flags: RTF_UP, maskPrefixLength: 1),
        RouteLookupResult(interface: "lo0", flags: RTF_REJECT, maskPrefixLength: 1)
    ] {
        try check(!RoutingTable.isGuardRoute(nonGuard), "Non-guard route was accepted as VIF Lockdown")
    }
    let encodedLockdown = try JSON.encode(active)
    try check(encodedLockdown.contains("\"ipv4_lower\":true") && encodedLockdown.contains("\"ipv6_upper\":true") &&
              encodedLockdown.contains("\"state\":\"active\""),
              "VIFLockdownStatus JSON keys diverged from snake_case schema")
    try check(try JSON.decode(VIFLockdownStatus.self, from: Data(encodedLockdown.utf8)) == active,
              "VIFLockdownStatus JSON round-trip failed")

    let normalSnapshot = GuardSnapshot(runId: "vif-fixture", firewallVerifiedUptime: SystemClock.seconds,
                                       allowed: true, configurationMode: "routes", readiness: nil,
                                       session: nil, reasons: [], enforcement: "persistent_tcp_udp_egress",
                                       vifLockdown: active)
    let snapshotJSON = try JSON.encode(normalSnapshot)
    let decodedSnapshot = try JSON.decode(GuardSnapshot.self, from: Data(snapshotJSON.utf8))
    try check(snapshotJSON.contains("\"vif_lockdown\"") && decodedSnapshot.version == 1 &&
              decodedSnapshot.vifLockdown == active,
              "GuardSnapshot lost vif_lockdown or changed normal snapshot version")
    let maintenanceSnapshot = GuardSnapshot(runId: "vif-maint", firewallVerifiedUptime: SystemClock.seconds,
                                            allowed: false, configurationMode: "maintenance", readiness: nil,
                                            session: nil, reasons: ["maintenance"],
                                            enforcement: "os_update_maintenance", systemUpdateId: UUID(),
                                            vifLockdown: active)
    try check(maintenanceSnapshot.version == 2 && maintenanceSnapshot.vifLockdown == active,
              "Maintenance snapshot lost version 2 or vifLockdown")
    try check(RoutingTable.contiguousPrefixLength([0, 0, 0, 0]) == 0 &&
              RoutingTable.contiguousPrefixLength([0x80, 0, 0, 0]) == 1 &&
              RoutingTable.contiguousPrefixLength([0xc0, 0, 0, 0]) == 2 &&
              RoutingTable.contiguousPrefixLength([0xe0, 0, 0, 0]) == 3 &&
              RoutingTable.contiguousPrefixLength([0xff, 0xff, 0xff, 0xff]) == 32 &&
              RoutingTable.contiguousPrefixLength([0x80, 0x01, 0, 0]) == nil,
              "Contiguous prefix length calculation failed")
    print("PASS: VIFLockdownStatus state derivation, guard-route filters and snapshot round-trip")
}

private func liveRoutingTableCrossCheckTests() throws {
    func routeField(_ output: String, _ name: String) -> String? {
        output.split(separator: "\n").compactMap { line -> String? in
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard trimmed.hasPrefix(name + ":") else { return nil }
            return trimmed.dropFirst(name.count + 1).trimmingCharacters(in: .whitespaces)
        }.first
    }
    func routeFlags(_ output: String) -> Set<String> {
        guard let raw = routeField(output, "flags"),
              let open = raw.firstIndex(of: "<"), let close = raw.firstIndex(of: ">"), open < close else { return [] }
        return Set(raw[raw.index(after: open)..<close].split(separator: ",").map(String.init))
    }
    for probe in RoutingTable.publicIPv4Probes {
        let cli = try Command.run("/sbin/route", ["-n", "get", probe])
        let native = try RoutingTable.lookupIPv4(destination: probe)
        if cli.status == 0 {
            let cliInterface = routeField(cli.output, "interface")
            let flags = routeFlags(cli.output)
            try check(native?.interface == cliInterface &&
                      native?.isUp == flags.contains("UP") &&
                      native?.isReject == flags.contains("REJECT") &&
                      native?.isBlackhole == flags.contains("BLACKHOLE"),
                      "Native PF_ROUTE disagreed with /sbin/route for \(probe): native=\(String(describing: native)) cli=\(cliInterface ?? "nil") flags=\(flags)")
        } else {
            try check(native == nil, "Native PF_ROUTE found a route for \(probe) when /sbin/route failed")
        }
    }
    let ipv4GuardSpecs: [(String, String, [String])] = [
        ("0.0.0.0", "128.0.0.0", ["-n", "get", "-net", "0.0.0.0/1"]),
        ("128.0.0.0", "128.0.0.0", ["-n", "get", "-net", "128.0.0.0/1"])
    ]
    var expectedIPv4Guards: [Bool] = []
    for (dst, mask, args) in ipv4GuardSpecs {
        let cli = try Command.run("/sbin/route", args)
        let native = try RoutingTable.lookupIPv4(destination: dst, netmask: mask)
        let cliGuard = cli.status == 0 && routeField(cli.output, "interface") == "lo0" &&
            routeField(cli.output, "mask") == "128.0.0.0" &&
            routeFlags(cli.output).isSuperset(of: ["UP", "REJECT"])
        try check(RoutingTable.isGuardRoute(native) == cliGuard,
                  "Native IPv4 /1 guard check disagreed with /sbin/route for \(dst)/1: native=\(String(describing: native)) cliGuard=\(cliGuard)")
        expectedIPv4Guards.append(cliGuard)
    }
    let ipv6GuardSpecs: [(String, [String])] = [
        ("::", ["-n", "get", "-inet6", "-net", "::/1"]),
        ("8000::", ["-n", "get", "-inet6", "-net", "8000::/1"])
    ]
    var expectedIPv6Guards: [Bool] = []
    for (dst, args) in ipv6GuardSpecs {
        let cli = try Command.run("/sbin/route", args)
        let native = try RoutingTable.lookupIPv6(destination: dst, prefixLength: 1)
        let cliGuard = cli.status == 0 && routeField(cli.output, "interface") == "lo0" &&
            routeField(cli.output, "mask") == "8000::" &&
            routeFlags(cli.output).isSuperset(of: ["UP", "REJECT"])
        try check(RoutingTable.isGuardRoute(native) == cliGuard,
                  "Native IPv6 /1 guard check disagreed with /sbin/route for \(dst)/1: native=\(String(describing: native)) cliGuard=\(cliGuard)")
        expectedIPv6Guards.append(cliGuard)
    }
    let liveLockdown = try Probe.vifLockdownStatus()
    let expectedLockdown = VIFLockdownStatus(ipv4Lower: expectedIPv4Guards[0], ipv4Upper: expectedIPv4Guards[1],
                                             ipv6Lower: expectedIPv6Guards[0], ipv6Upper: expectedIPv6Guards[1])
    try check(liveLockdown == expectedLockdown,
              "Probe.vifLockdownStatus() \(liveLockdown) disagreed with /sbin/route \(expectedLockdown)")
    print("PASS: live native PF_ROUTE matches /sbin/route across all 4 IPv4 quadrants and all 4 VIF Lockdown /1 routes (state=\(liveLockdown.state.rawValue))")
}

private func quadrantRouteOwnershipTests() throws {
    let okRoute = RouteLookupResult(interface: "utun11", flags: RTF_UP, maskPrefixLength: 2)
    try check(try RoutingTable.publicIPv4Owned(by: "utun11", lookup: { _ in okRoute }),
              "All four quadrants owned by utun11 should pass")
    try check(!(try RoutingTable.publicIPv4Owned(by: "", lookup: { _ in okRoute })),
              "Empty interface must not own public IPv4")
    try check(!(try RoutingTable.publicIPv4Owned(by: "utun11", lookup: { host in
        host == "128.0.0.1" ? RouteLookupResult(interface: "utun99", flags: RTF_UP, maskPrefixLength: 1) : okRoute
    })), "/1 upper-half hijack was not detected")
    try check(!(try RoutingTable.publicIPv4Owned(by: "utun11", lookup: { host in
        host == "32.0.0.1" ? RouteLookupResult(interface: "lo0", flags: RTF_UP | RTF_REJECT, maskPrefixLength: 1) : okRoute
    })), "RTF_REJECT route passed publicIPv4Owned")
    try check(!(try RoutingTable.publicIPv4Owned(by: "utun11", lookup: { host in
        host == "64.0.0.1" ? RouteLookupResult(interface: "utun11", flags: RTF_UP | RTF_BLACKHOLE, maskPrefixLength: 2) : okRoute
    })), "RTF_BLACKHOLE route passed publicIPv4Owned")
    try check(!(try RoutingTable.publicIPv4Owned(by: "utun11", lookup: { host in
        host == "192.0.2.1" ? RouteLookupResult(interface: "utun11", flags: 0, maskPrefixLength: 2) : okRoute
    })), "Down route passed publicIPv4Owned")
    try check(!(try RoutingTable.publicIPv4Owned(by: "utun11", lookup: { host in
        host == "192.0.2.1" ? nil : okRoute
    })), "Missing route passed publicIPv4Owned")
    print("PASS: 4-quadrant LPM route ownership detects /1 hijacks, reject/blackhole, down and missing routes")
}

private func surgeProxyProtocolTests() throws {
    let groupCheck = RouteCheck(url: "https://example.com", requiredGroup: "Proxy")
    for proxyType in ["http2", "vless", "VLESS", "anytls", "AnyTLS", "trust-tunnel", "Trust-Tunnel",
                      "juicity", "mieru", "external"] {
        let explanation: [String: Any] = ["rule-policy": "Proxy", "final": "Node-1", "final-type": proxyType,
                                          "steps": [["group": "Proxy", "selected": "Node-1"]]]
        let evaluated = try RouteResult.evaluate(JSONSerialization.data(withJSONObject: explanation), check: groupCheck)
        try check(evaluated.ready, "Surge 6.13.0 proxy type \(proxyType) was rejected")
    }
    for rejectedType in ["direct", "reject", "select", "url-test", "fallback", "load-balance", "smart", "unknown-proto"] {
        let explanation: [String: Any] = ["rule-policy": "Proxy", "final": "Node-1", "final-type": rejectedType,
                                          "steps": [["group": "Proxy", "selected": "Node-1"]]]
        let evaluated = try RouteResult.evaluate(JSONSerialization.data(withJSONObject: explanation), check: groupCheck)
        try check(!evaluated.ready, "Non-proxy or unknown type \(rejectedType) was accepted")
    }
    for blockedPolicy in ["DIRECT", "REJECT", "REJECT-DROP", "REJECT-NO-DROP", "reject-no-drop", "REJECT-TINYGIF"] {
        try check(!groupCheck.allowsFinalPolicy(blockedPolicy), "Blocked final policy \(blockedPolicy) was accepted")
        let explanation: [String: Any] = ["rule-policy": "Proxy", "final": blockedPolicy, "final-type": "vless",
                                          "steps": [["group": "Proxy", "selected": blockedPolicy]]]
        let evaluated = try RouteResult.evaluate(JSONSerialization.data(withJSONObject: explanation), check: groupCheck)
        try check(!evaluated.ready, "Blocked final policy \(blockedPolicy) passed RouteResult.evaluate")
        try rejects {
            try Configuration(version: 1, mode: "routes",
                              routeChecks: [RouteCheck(url: "https://example.com", requiredGroup: "Proxy",
                                                       allowedFinalPolicies: [blockedPolicy])]).validate()
        }
    }
    print("PASS: Surge 6.13.0 proxy protocols accepted; REJECT-NO-DROP, group types and unknown types rejected")
}

private func persistentUDPTests() throws {
    let groupCheck = RouteCheck(url: "https://example.com", requiredGroup: "Proxy")
    let tcpOnlyConfig = Configuration(version: 1, mode: "routes", routeChecks: [groupCheck], persistentTCP: true, allowLANTCP: true)
    let tcpOnlyJSON = try JSON.encode(tcpOnlyConfig)
    try check(!tcpOnlyJSON.contains("persistent_udp") && tcpOnlyConfig.enforcement == "persistent_tcp_egress",
              "Omitted persistent_udp changed legacy JSON or enforcement")
    let tcpUDPConfig = Configuration(version: 1, mode: "routes", routeChecks: [groupCheck],
                                     persistentTCP: true, allowLANTCP: true, persistentUDP: true)
    let tcpUDPJSON = try tcpUDPConfig.encoded()
    try check(tcpUDPJSON.contains("\"persistent_udp\" : true") &&
              tcpUDPConfig.usesPersistentUDP &&
              tcpUDPConfig.enforcement == "persistent_tcp_udp_egress" &&
              (try Configuration.decode(Data(tcpUDPJSON.utf8)) == tcpUDPConfig),
              "persistent_udp failed validated serialization/decoding")
    try check(try tcpUDPConfig.fingerprint() != tcpOnlyConfig.fingerprint(),
              "Enabling persistent_udp reused the TCP-only fingerprint")
    try rejects { try Configuration(version: 1, mode: "enhanced", routeChecks: [], persistentUDP: true).validate() }
    try rejects { try Configuration(version: 1, mode: "enhanced", routeChecks: [], persistentTCP: false, persistentUDP: true).validate() }
    try Configuration(version: 1, mode: "enhanced", routeChecks: [], persistentUDP: false).validate()
    for bad in ["null", "0", "1", "\"true\"", "[]", "{}"] {
        try rejects {
            _ = try Configuration.decode(Data("{\"version\":1,\"mode\":\"enhanced\",\"route_checks\":[],\"persistent_tcp\":true,\"persistent_udp\":\(bad)}".utf8))
        }
    }
    try rejects { try Firewall(historyPath: nil).allow(group: nil, interface: nil, includeUDP: true) }

    let lanBindings = [LANTCPBinding(interface: "en0", address: "192.168.50.2")]
    let usbBindings = [USBTCPBinding(interface: "en11", address: "fe80::1234")]
    let awdlBindings = [USBTCPBinding(interface: "awdl0", address: "fe80::abcd")]
    let tcpOnlyRules = try Policy.persistentTCP(group: 60000, interface: "utun42",
                                                lanTCPBindings: lanBindings, usbTCPBindings: usbBindings,
                                                awdlTCPBindings: awdlBindings, includeUDP: false)
    try check(!tcpOnlyRules.contains("surge-guard-udp-block") && !tcpOnlyRules.contains("SG_LINK"),
              "Default persistentTCP unexpectedly included UDP rules")
    let combinedRules = try Policy.persistentTCP(group: 60000, interface: "utun42",
                                                 lanTCPBindings: lanBindings, usbTCPBindings: usbBindings,
                                                 awdlTCPBindings: awdlBindings, includeUDP: true)
    for required in ["surge-guard-vif\"", "surge-guard-vif-udp\"", "surge-guard-egress\"",
                     "surge-guard-egress-udp\"", "surge-guard-tcp-block\"", "surge-guard-udp-block\"",
                     "SG_LINK", "keep state (if-bound)"] {
        try check(combinedRules.contains(required), "Combined persistent TCP+UDP rules missing \(required)")
    }
    let pfParsed = try Command.checked("/sbin/pfctl", ["-n", "-v", "-a", Policy.anchor, "-f", "-"], input: combinedRules)
    for expected in ["surge-guard-vif", "surge-guard-vif-udp", "surge-guard-egress",
                     "surge-guard-egress-udp", "surge-guard-tcp-block", "surge-guard-udp-block", "SG_LINK"] {
        try check(pfParsed.contains(expected), "Native PF canonical output missing \(expected)")
    }
    print("PASS: persistent_udp validation, fingerprint separation and native PF syntax for LAN+USB+AWDL+TCP+UDP")
}

private func gateVIFLockdownPolicyTests() throws {
    let absent = VIFLockdownStatus(ipv4Lower: false, ipv4Upper: false, ipv6Lower: false, ipv6Upper: false)
    let active = VIFLockdownStatus(ipv4Lower: true, ipv4Upper: true, ipv6Lower: true, ipv6Upper: true)
    let partial = VIFLockdownStatus(ipv4Lower: true, ipv4Upper: false, ipv6Lower: false, ipv6Upper: false)
    try check(GateVIFLockdownPolicy.shouldDeferSurgeQuitForOSPowerAction(vifLockdown: active) &&
              GateVIFLockdownPolicy.shouldDeferSurgeQuitForOSPowerAction(vifLockdown: partial) &&
              !GateVIFLockdownPolicy.shouldDeferSurgeQuitForOSPowerAction(vifLockdown: absent) &&
              !GateVIFLockdownPolicy.shouldDeferSurgeQuitForOSPowerAction(vifLockdown: nil),
              "Ordered shutdown deferral policy mishandled VIF Lockdown states")
    try check(GateVIFLockdownPolicy.identityRepairQuitMode(vifLockdown: active) == .promptAware &&
              GateVIFLockdownPolicy.identityRepairQuitMode(vifLockdown: partial) == .promptAware &&
              GateVIFLockdownPolicy.identityRepairQuitMode(vifLockdown: absent) == .normal &&
              GateVIFLockdownPolicy.identityRepairQuitMode(vifLockdown: nil) == .normal,
              "Identity repair quit mode mishandled VIF Lockdown states")
    let resumeUpdate = GateUpdate(paused: false)
    let pauseUpdate = GateUpdate(paused: true)
    try check(resumeUpdate.acknowledged(by: resumeUpdate, state: "waiting_vif_lockdown_quit", fresh: true) &&
              !pauseUpdate.acknowledged(by: pauseUpdate, state: "waiting_vif_lockdown_quit", fresh: true),
              "GateUpdate acknowledgement mishandled waiting_vif_lockdown_quit")
    let waitingPromptReport = try JSON.decode(GateStatusReport.self, from: Data("""
    {"running":true,"fresh":true,"status":{"state":"waiting_vif_lockdown_quit","pending":[]}}
    """.utf8))
    try check(waitingPromptReport.menuTitle(guardAllowed: false) == "🟠 等待确认 Surge 退出（VIF 锁定）",
              "Unexpected SwiftBar Gate menu title for waiting_vif_lockdown_quit")
    let deferredLog = LogReader.format("{\"event\":\"surge_quit_deferred_for_vif_lockdown\",\"details\":{\"vif_lockdown_state\":\"active\"}}")
    try check(deferredLog.contains("VIF 锁定") && deferredLog.contains("电源事件"),
              "LogReader failed to format surge_quit_deferred_for_vif_lockdown")
    let promptLog = LogReader.format("{\"event\":\"surge_quit_vif_lockdown_prompt\",\"details\":{\"surge_pid\":123,\"vif_lockdown_state\":\"active\"}}")
    try check(promptLog.contains("保持锁定并退出") && promptLog.contains("123"),
              "LogReader failed to format surge_quit_vif_lockdown_prompt")
    let changedLog = LogReader.format("{\"event\":\"vif_lockdown_changed\",\"details\":{\"state\":\"active\",\"ipv4_lower\":true,\"ipv4_upper\":true,\"ipv6_lower\":true,\"ipv6_upper\":true}}")
    try check(changedLog.contains("Surge VIF 锁定内核路由状态变化") && changedLog.contains("active"),
              "LogReader failed to format vif_lockdown_changed")
    let probeFailedLog = LogReader.format("{\"event\":\"vif_lockdown_probe_failed\",\"message\":\"errno 12\"}")
    try check(probeFailedLog.contains("检测失败") && probeFailedLog.contains("不改变 PF"),
              "LogReader failed to format vif_lockdown_probe_failed")
    print("PASS: Gate VIF Lockdown deferral/prompt policy, menu title and LogReader formatting")
}

private func kernelTaskEgressTests() throws {
    let header = ",interface,state,bytes_in,bytes_out,\n"
    let frame1 = header + "kernel_task.0,,,100,200,\n"
    let frame2 = header + "kernel_task.0,,,0,0,\n" +
        "udp4 *:5353<->*:*,en0,,10,20,\n" +
        "App.501,,,10,20,\n" +
        "tcp4 192.168.1.2:5000<->1.1.1.1:443,en0,Established,10,20,\n"
    let kernelObserved = try EgressObservation.parse(frame1 + frame2, surgeInterface: "utun11", surgePID: 999)
    try check(kernelObserved.flows.contains(where: { $0.pid == 0 && $0.process == "kernel_task" }) &&
              kernelObserved.flows.contains(where: { $0.pid == 501 && $0.process == "App" }),
              "EgressObservation.parse failed to accept kernel_task.0")
    for malformedRow in ["invalid-process,,,0,0,\n", "other.0,,,0,0,\n", "foo.-1,,,0,0,\n", ".0,,,0,0,\n", "kernel_task.abc,,,0,0,\n"] {
        try rejects { _ = try EgressObservation.parse(frame1 + header + malformedRow, surgeInterface: "utun11", surgePID: 999) }
    }
    let kernelLogRecord: [String: Any] = [
        "event": "egress_path_observed",
        "details": ["flows": [["pid": 0, "process": "kernel_task", "process_kind": "kernel",
                               "destination_scope": "local_or_reserved", "interface": "en0",
                               "transport": "udp4", "local_endpoint": "*:5353", "remote_endpoint": "*:*",
                               "sent_bytes": 20, "received_bytes": 10]]]
    ]
    let kernelLog = LogReader.format(String(decoding: try JSONSerialization.data(withJSONObject: kernelLogRecord), as: UTF8.self))
    try check(kernelLog.contains("kernel_task") && kernelLog.contains("内核"),
              "LogReader did not classify kernel egress flow cleanly")
    print("PASS: EgressObservation accepts kernel_task.0 and rejects arbitrary PID 0 or malformed rows")
}

private func independentUnlockActionTests() throws {
    let actionDir = FileManager.default.temporaryDirectory.appendingPathComponent("vif-action-test-" + UUID().uuidString)
    try FileManager.default.createDirectory(at: actionDir, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o755])
    defer { try? FileManager.default.removeItem(at: actionDir) }
    let dir = actionDir.path
    let project = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    var script = try String(contentsOf: project.appendingPathComponent("integrations/swiftbar/surge-guard-action.sh"))
    let mock = dir + "/mock"
    let mockBody = """
    #!/bin/sh
    kind=$1; shift
    case "$kind" in
      id) echo 501 ;;
      sudo) case "$1" in -v) exit 0 ;; -n) shift ;; esac; exec "$@" ;;
      launchctl) echo 'Could not find service' >&2; exit 113 ;;
      kill) exit 1 ;;
      sleep|logger|pfctl) exit 0 ;;
      perl) exec /usr/bin/perl "$@" ;;
      route)
        if [ -f '\(dir)/vif-v4' ] && [ "$3" = -net ]; then
          printf '  mask: 128.0.0.0\\n  interface: lo0\\n  flags: <UP,GATEWAY,REJECT,DONE,STATIC>\\n'
        elif [ -f '\(dir)/vif-v6' ] && [ "$3" = -inet6 ]; then
          printf '  mask: 8000::\\n  interface: lo0\\n  flags: <UP,GATEWAY,REJECT,DONE,STATIC>\\n'
        elif [ -f '\(dir)/non-slash1' ]; then
          printf '  mask: default\\n  interface: lo0\\n  flags: <UP,GATEWAY,REJECT,DONE,STATIC>\\n'
        else
          printf '  mask: default\\n  interface: en0\\n  flags: <UP,GATEWAY,DONE,STATIC>\\n'
        fi
        exit 0 ;;
    esac
    """
    try mockBody.write(toFile: mock, atomically: true, encoding: .utf8)
    chmod(mock, 0o700)
    for tool in ["sudo", "launchctl", "kill", "sleep", "pfctl", "id", "perl", "logger", "route"] {
        let path = dir + "/" + tool
        try "#!/bin/sh\nexec '\(mock)' \(tool) \"$@\"\n".write(toFile: path, atomically: true, encoding: .utf8)
        chmod(path, 0o700)
    }
    script = script.replacingOccurrences(of: "guard_bin=/Library/PrivilegedHelperTools/surge-guard", with: "guard_bin='\(dir)/guard'")
        .replacingOccurrences(of: "public_state_dir=\"/Library/Application Support/SurgeGuard\"", with: "public_state_dir='\(dir)'")
        .replacingOccurrences(of: "route_bin=/sbin/route", with: "route_bin='\(dir)/route'")
        .replacingOccurrences(of: "/bin/launchctl", with: "\(dir)/launchctl")
        .replacingOccurrences(of: "/bin/kill", with: "\(dir)/kill")
        .replacingOccurrences(of: "/bin/sleep", with: "\(dir)/sleep")
        .replacingOccurrences(of: "/sbin/pfctl", with: "\(dir)/pfctl")
        .replacingOccurrences(of: "/usr/bin/perl", with: "\(dir)/perl")
        .replacingOccurrences(of: "/usr/bin/logger", with: "\(dir)/logger")
        .replacingOccurrences(of: "$> == 0", with: "$> == \(geteuid())")
        .replacingOccurrences(of: "$info[4] == 0", with: "$info[4] == \(geteuid())")
        .replacingOccurrences(of: "\"/private/var/db/surge-guard/management.lock\"", with: "\"\(dir)/management.lock\"")
        .replacingOccurrences(of: "\"/private/var/db/surge-guard/lock\"", with: "\"\(dir)/lock\"")
        .replacingOccurrences(of: "lstat(\"/private/var/db/surge-guard\")", with: "lstat(\"\(dir)\")")
        .replacingOccurrences(of: "sudo ", with: "'\(dir)/sudo' ")
        .replacingOccurrences(of: "$(id -u)", with: "$('\(dir)/id' -u)")
    let scriptPath = dir + "/action.sh"
    try script.write(toFile: scriptPath, atomically: true, encoding: .utf8)
    let staleStatus = dir + "/status.json"
    let unlockMarker = dir + "/unlocked.json"
    try "{\"stale\":true}\n".write(toFile: staleStatus, atomically: true, encoding: .utf8)
    try "".write(toFile: dir + "/vif-v4", atomically: true, encoding: .utf8)
    let warnedV4 = try Command.run("/bin/bash", [scriptPath, "unlock"], timeout: 10)
    try check(warnedV4.status == 0 && warnedV4.output.contains("Protection is OFF") &&
              warnedV4.output.contains("WARNING: Surge VIF Lockdown kernel reject routes"),
              "Unlock did not succeed or warn on IPv4 VIF Lockdown: \(warnedV4.combined)")
    try check(!FileManager.default.fileExists(atPath: staleStatus),
              "Independent unlock left stale status.json behind")
    try check(FileManager.default.fileExists(atPath: unlockMarker),
              "Independent unlock did not write unlocked.json")
    var markerStat = stat()
    try check(lstat(unlockMarker, &markerStat) == 0 && (markerStat.st_mode & 0o777) == 0o644,
              "unlocked.json permissions were not 0644")
    let markerObject = try JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: unlockMarker))) as? [String: String]
    try check(markerObject?["boot_id"] == SystemClock.bootID && !SystemClock.bootID.isEmpty,
              "unlocked.json boot_id did not match current boot")

    try FileManager.default.removeItem(atPath: dir + "/vif-v4")
    try "".write(toFile: dir + "/vif-v6", atomically: true, encoding: .utf8)
    let warnedV6 = try Command.run("/bin/bash", [scriptPath, "unlock"], timeout: 10)
    try check(warnedV6.status == 0 && warnedV6.output.contains("WARNING: Surge VIF Lockdown kernel reject routes"),
              "Unlock missed IPv6-only VIF Lockdown reject routes")

    try FileManager.default.removeItem(atPath: dir + "/vif-v6")
    try "".write(toFile: dir + "/non-slash1", atomically: true, encoding: .utf8)
    let nonSlash1 = try Command.run("/bin/bash", [scriptPath, "unlock"], timeout: 10)
    try check(nonSlash1.status == 0 && !nonSlash1.output.contains("WARNING: Surge VIF Lockdown"),
              "Unlock mistook a non-/1 lo0 reject route for VIF Lockdown")

    try FileManager.default.removeItem(atPath: dir + "/non-slash1")
    let unwarned = try Command.run("/bin/bash", [scriptPath, "unlock"], timeout: 10)
    try check(unwarned.status == 0 && !unwarned.output.contains("WARNING: Surge VIF Lockdown"),
              "Unlock emitted VIF Lockdown warning when reject routes were absent")
    print("PASS: surge-guard-action.sh unlock publishes unlocked.json, removes stale status.json and checks IPv4/IPv6 /1 VIF Lockdown routes")
}
