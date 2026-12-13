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
    let absent = VIFLockdownStatus(ipv4SplitLowerMatched: 0, ipv4LegacyLower: false, ipv4Upper: false, ipv6Lower: false, ipv6Upper: false)
    let splitIPv4Active = VIFLockdownStatus(ipv4SplitLowerMatched: 7, ipv4LegacyLower: false, ipv4Upper: true, ipv6Lower: false, ipv6Upper: false)
    let splitDualActive = VIFLockdownStatus(ipv4SplitLowerMatched: 7, ipv4LegacyLower: false, ipv4Upper: true, ipv6Lower: true, ipv6Upper: true)
    let legacyIPv4Active = VIFLockdownStatus(ipv4Lower: true, ipv4Upper: true, ipv6Lower: false, ipv6Upper: false)
    let legacyDualActive = VIFLockdownStatus(ipv4Lower: true, ipv4Upper: true, ipv6Lower: true, ipv6Upper: true)
    let splitPartialOne = VIFLockdownStatus(ipv4SplitLowerMatched: 1, ipv4LegacyLower: false, ipv4Upper: false, ipv6Lower: false, ipv6Upper: false)
    let splitPartialSixWithUpper = VIFLockdownStatus(ipv4SplitLowerMatched: 6, ipv4LegacyLower: false, ipv4Upper: true, ipv6Lower: false, ipv6Upper: false)
    let splitPartialNoUpper = VIFLockdownStatus(ipv4SplitLowerMatched: 7, ipv4LegacyLower: false, ipv4Upper: false, ipv6Lower: false, ipv6Upper: false)
    let halfIPv6Lower = VIFLockdownStatus(ipv4SplitLowerMatched: 7, ipv4LegacyLower: false, ipv4Upper: true, ipv6Lower: true, ipv6Upper: false)
    let halfIPv6Upper = VIFLockdownStatus(ipv4SplitLowerMatched: 7, ipv4LegacyLower: false, ipv4Upper: true, ipv6Lower: false, ipv6Upper: true)
    let ipv6Only = VIFLockdownStatus(ipv4SplitLowerMatched: 0, ipv4LegacyLower: false, ipv4Upper: false, ipv6Lower: true, ipv6Upper: true)

    try check(absent.state == .absent && !absent.anyInstalled && !absent.fullyActive &&
              absent.ipv4Count == 0 && absent.ipv4Total == 8 && absent.ipv6Count == 0 && absent.ipv6Total == 2,
              "All-false VIF Lockdown status was not absent")
    try check(splitIPv4Active.state == .active && splitIPv4Active.anyInstalled && splitIPv4Active.fullyActive &&
              splitIPv4Active.ipv4Lower && splitIPv4Active.ipv4Upper && !splitIPv4Active.ipv6Active &&
              splitIPv4Active.ipv4Matched == 8 && splitIPv4Active.ipv4Expected == 8 &&
              splitIPv4Active.ipv6Matched == 0 && splitIPv4Active.ipv6Expected == 2 &&
              splitIPv4Active.menuSummary == "IPv4 8/8，未启用 IPv6 锁定" &&
              splitIPv4Active.diagnosticSummary == "IPv4 8/8 (lower=true, upper=true), IPv6 0/2 (::/1=false, 8000::/1=false)",
              "Split IPv4-only VIF Lockdown status was misclassified")
    try check(splitDualActive.state == .active && splitDualActive.ipv6Active &&
              splitDualActive.ipv4Matched == 8 && splitDualActive.ipv4Expected == 8 &&
              splitDualActive.ipv6Matched == 2 && splitDualActive.ipv6Expected == 2 &&
              splitDualActive.menuSummary == "IPv4 8/8 + IPv6 2/2",
              "Split dual-stack VIF Lockdown status was misclassified")
    try check(legacyIPv4Active.state == .active && legacyIPv4Active.ipv4Matched == 2 && legacyIPv4Active.ipv4Expected == 2 &&
              legacyIPv4Active.ipv6Matched == 0 && legacyIPv4Active.menuSummary == "IPv4 2/2，未启用 IPv6 锁定",
              "Legacy IPv4-only VIF Lockdown status was misclassified")
    try check(legacyDualActive.state == .active && legacyDualActive.ipv4Matched == 2 && legacyDualActive.ipv4Expected == 2 &&
              legacyDualActive.ipv6Matched == 2 && legacyDualActive.menuSummary == "IPv4 2/2 + IPv6 2/2",
              "Legacy dual-stack VIF Lockdown status was misclassified")
    try check(splitPartialOne.state == .partial && splitPartialOne.anyInstalled && !splitPartialOne.fullyActive &&
              !splitPartialOne.ipv4Lower && !splitPartialOne.ipv4Upper &&
              splitPartialOne.ipv4Matched == 1 && splitPartialOne.ipv4Expected == 8 &&
              splitPartialOne.menuSummary == "IPv4 1/8，IPv6 0/2",
              "Single split IPv4 route without 128/1 was not classified as partial")
    try check(splitPartialSixWithUpper.state == .partial && !splitPartialSixWithUpper.ipv4Lower &&
              splitPartialSixWithUpper.ipv4Upper && splitPartialSixWithUpper.ipv4Matched == 7,
              "6/7 split IPv4 + 128/1 was not classified as partial")
    try check(splitPartialNoUpper.state == .partial && splitPartialNoUpper.ipv4Lower && !splitPartialNoUpper.ipv4Upper &&
              splitPartialNoUpper.ipv4Matched == 7,
              "7/7 split IPv4 without 128/1 was not classified as partial")
    try check(halfIPv6Lower.state == .partial && halfIPv6Upper.state == .partial &&
              halfIPv6Lower.ipv6Matched == 1 && halfIPv6Upper.ipv6Matched == 1,
              "Half IPv6 with full IPv4 was not classified as partial")
    try check(ipv6Only.state == .partial && ipv6Only.anyInstalled && !ipv6Only.fullyActive &&
              ipv6Only.ipv4Matched == 0 && ipv6Only.ipv6Matched == 2,
              "IPv6-only VIF Lockdown was not classified as partial")

    for mask in 0..<16 {
        let status = VIFLockdownStatus(ipv4Lower: mask & 1 != 0, ipv4Upper: mask & 2 != 0,
                                       ipv6Lower: mask & 4 != 0, ipv6Upper: mask & 8 != 0)
        let expected: VIFLockdownStatus.State = mask == 0 ? .absent : (mask == 3 || mask == 15) ? .active : .partial
        try check(status.state == expected,
                  "Legacy VIF Lockdown mask \(mask) expected \(expected), got \(status.state)")
    }

    try check(RoutingTable.isGuardRoute(RouteLookupResult(interface: "lo0", flags: RTF_UP | RTF_REJECT, maskPrefixLength: 1)),
              "Valid /1 lo0 reject guard route was rejected")
    try check(RoutingTable.isGuardRoute(RouteLookupResult(interface: "lo0", flags: RTF_UP | RTF_REJECT, maskPrefixLength: 8),
                                        expectedPrefixLength: 8),
              "Valid /8 lo0 reject guard route was rejected")
    try check(!RoutingTable.isGuardRoute(RouteLookupResult(interface: "lo0", flags: RTF_UP | RTF_REJECT, maskPrefixLength: 1),
                                         expectedPrefixLength: 2),
              "Mismatched prefix length /1 passed expectedPrefixLength 2")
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

    let splitLookupStatus = try RoutingTable.vifLockdownStatus(
        ipv4Lookup: { dst, mask in
            if let spec = RoutingTable.ipv4SplitLowerGuardSpecs.first(where: { $0.destination == dst && $0.netmask == mask }) {
                return RouteLookupResult(interface: "lo0", flags: RTF_UP | RTF_REJECT, maskPrefixLength: spec.prefixLength)
            }
            if dst == "128.0.0.0" && mask == "128.0.0.0" {
                return RouteLookupResult(interface: "lo0", flags: RTF_UP | RTF_REJECT, maskPrefixLength: 1)
            }
            return nil
        },
        ipv6Lookup: { _, _ in nil }
    )
    try check(splitLookupStatus == splitIPv4Active,
              "RoutingTable.vifLockdownStatus misclassified Surge 6.13.0 split IPv4 routes: \(splitLookupStatus)")

    let badMaskStatus = try RoutingTable.vifLockdownStatus(
        ipv4Lookup: { dst, mask in
            if let spec = RoutingTable.ipv4SplitLowerGuardSpecs.first(where: { $0.destination == dst && $0.netmask == mask }) {
                let wrongPrefix = spec.destination == "64.0.0.0" ? 1 : spec.prefixLength
                return RouteLookupResult(interface: "lo0", flags: RTF_UP | RTF_REJECT, maskPrefixLength: wrongPrefix)
            }
            if dst == "128.0.0.0" && mask == "128.0.0.0" {
                return RouteLookupResult(interface: "lo0", flags: RTF_UP | RTF_REJECT, maskPrefixLength: 1)
            }
            return nil
        },
        ipv6Lookup: { _, _ in nil }
    )
    try check(badMaskStatus.state == .partial && badMaskStatus.ipv4Matched == 7,
              "Wrong prefix on a split route was not flagged as partial: \(badMaskStatus)")

    try rejects {
        _ = try RoutingTable.vifLockdownStatus(
            ipv4Lookup: { _, _ in throw GuardError("synthetic route error") },
            ipv6Lookup: { _, _ in nil }
        )
    }

    let encodedLockdown = try JSON.encode(splitIPv4Active)
    try check(encodedLockdown.contains("\"ipv4_lower\":true") && encodedLockdown.contains("\"ipv4_upper\":true") &&
              encodedLockdown.contains("\"ipv4_matched\":8") && encodedLockdown.contains("\"ipv4_expected\":8") &&
              encodedLockdown.contains("\"ipv6_matched\":0") && encodedLockdown.contains("\"ipv6_expected\":2") &&
              encodedLockdown.contains("\"state\":\"active\""),
              "VIFLockdownStatus JSON keys diverged from snake_case schema")
    try check(try JSON.decode(VIFLockdownStatus.self, from: Data(encodedLockdown.utf8)) == splitIPv4Active,
              "VIFLockdownStatus JSON round-trip failed")

    let oldSnapshotJSON = """
    {"state":"active","ipv4_lower":true,"ipv4_upper":true,"ipv6_lower":false,"ipv6_upper":false}
    """
    let decodedOld = try JSON.decode(VIFLockdownStatus.self, from: Data(oldSnapshotJSON.utf8))
    try check(decodedOld.state == .active && decodedOld.ipv4Matched == nil && decodedOld.ipv4Expected == nil &&
              decodedOld.ipv4Count == 2 && decodedOld.ipv4Total == 2 &&
              decodedOld.ipv6Count == 0 && decodedOld.ipv6Total == 2 &&
              decodedOld.menuSummary == "IPv4 2/2，未启用 IPv6 锁定",
              "Old 5-key VIFLockdownStatus JSON failed backward-compatible decoding")

    let normalSnapshot = GuardSnapshot(runId: "vif-fixture", firewallVerifiedUptime: SystemClock.seconds,
                                       allowed: true, configurationMode: "routes", readiness: nil,
                                       session: nil, reasons: [], enforcement: "persistent_tcp_udp_egress",
                                       vifLockdown: splitIPv4Active)
    let snapshotJSON = try JSON.encode(normalSnapshot)
    let decodedSnapshot = try JSON.decode(GuardSnapshot.self, from: Data(snapshotJSON.utf8))
    try check(snapshotJSON.contains("\"vif_lockdown\"") && decodedSnapshot.version == 1 &&
              decodedSnapshot.vifLockdown == splitIPv4Active,
              "GuardSnapshot lost vif_lockdown or changed normal snapshot version")
    let maintenanceSnapshot = GuardSnapshot(runId: "vif-maint", firewallVerifiedUptime: SystemClock.seconds,
                                            allowed: false, configurationMode: "maintenance", readiness: nil,
                                            session: nil, reasons: ["maintenance"],
                                            enforcement: "os_update_maintenance", systemUpdateId: UUID(),
                                            vifLockdown: splitDualActive)
    try check(maintenanceSnapshot.version == 2 && maintenanceSnapshot.vifLockdown == splitDualActive,
              "Maintenance snapshot lost version 2 or vifLockdown")
    try check(RoutingTable.contiguousPrefixLength([0, 0, 0, 0]) == 0 &&
              RoutingTable.contiguousPrefixLength([0x80, 0, 0, 0]) == 1 &&
              RoutingTable.contiguousPrefixLength([0xc0, 0, 0, 0]) == 2 &&
              RoutingTable.contiguousPrefixLength([0xe0, 0, 0, 0]) == 3 &&
              RoutingTable.contiguousPrefixLength([0xff, 0xff, 0xff, 0xff]) == 32 &&
              RoutingTable.contiguousPrefixLength([0x80, 0x01, 0, 0]) == nil,
              "Contiguous prefix length calculation failed")
    print("PASS: VIFLockdownStatus split/legacy state derivation, guard-route filters, old JSON compatibility and snapshot round-trip")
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
    func checkIPv4GuardSpec(_ spec: IPv4GuardRouteSpec) throws -> Bool {
        let cli = try Command.run("/sbin/route", ["-n", "get", "-net", spec.cidr])
        let native = try RoutingTable.lookupIPv4(destination: spec.destination, netmask: spec.netmask)
        let cliGuard = cli.status == 0 && routeField(cli.output, "interface") == "lo0" &&
            routeField(cli.output, "mask") == spec.netmask &&
            routeFlags(cli.output).isSuperset(of: ["UP", "REJECT"])
        try check(RoutingTable.isGuardRoute(native, expectedPrefixLength: spec.prefixLength) == cliGuard,
                  "Native IPv4 guard check disagreed with /sbin/route for \(spec.cidr): native=\(String(describing: native)) cliGuard=\(cliGuard)")
        return cliGuard
    }
    var splitMatched = 0
    for spec in RoutingTable.ipv4SplitLowerGuardSpecs {
        if try checkIPv4GuardSpec(spec) { splitMatched += 1 }
    }
    let legacyLower = try checkIPv4GuardSpec(RoutingTable.ipv4LegacyLowerGuardSpec)
    let ipv4Upper = try checkIPv4GuardSpec(RoutingTable.ipv4UpperGuardSpec)

    var expectedIPv6Guards: [Bool] = []
    for dst in RoutingTable.ipv6GuardDestinations {
        let cli = try Command.run("/sbin/route", ["-n", "get", "-inet6", "-net", "\(dst)/1"])
        let native = try RoutingTable.lookupIPv6(destination: dst, prefixLength: 1)
        let cliGuard = cli.status == 0 && routeField(cli.output, "interface") == "lo0" &&
            routeField(cli.output, "mask") == "8000::" &&
            routeFlags(cli.output).isSuperset(of: ["UP", "REJECT"])
        try check(RoutingTable.isGuardRoute(native, expectedPrefixLength: 1) == cliGuard,
                  "Native IPv6 /1 guard check disagreed with /sbin/route for \(dst)/1: native=\(String(describing: native)) cliGuard=\(cliGuard)")
        expectedIPv6Guards.append(cliGuard)
    }
    let liveLockdown = try Probe.vifLockdownStatus()
    let expectedLockdown = VIFLockdownStatus(ipv4SplitLowerMatched: splitMatched, ipv4LegacyLower: legacyLower,
                                             ipv4Upper: ipv4Upper, ipv6Lower: expectedIPv6Guards[0],
                                             ipv6Upper: expectedIPv6Guards[1])
    try check(liveLockdown == expectedLockdown,
              "Probe.vifLockdownStatus() \(liveLockdown) disagreed with /sbin/route \(expectedLockdown)")
    print("PASS: live native PF_ROUTE matches /sbin/route across all 4 IPv4 quadrants and all 11 VIF Lockdown route specs (state=\(liveLockdown.state.rawValue), \(liveLockdown.diagnosticSummary))")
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
    try check(promptLog.contains("保持阻断并退出") && !promptLog.contains("保持锁定并退出") && promptLog.contains("123"),
              "LogReader failed to format surge_quit_vif_lockdown_prompt with updated label")
    let changedLogNew = LogReader.format("{\"event\":\"vif_lockdown_changed\",\"details\":{\"state\":\"active\",\"ipv4_lower\":true,\"ipv4_upper\":true,\"ipv6_lower\":false,\"ipv6_upper\":false,\"ipv4_matched\":8,\"ipv4_expected\":8,\"ipv6_matched\":0,\"ipv6_expected\":2}}")
    try check(changedLogNew.contains("Surge VIF 锁定内核路由状态变化") && changedLogNew.contains("IPv4 8/8，IPv6 0/2"),
              "LogReader failed to format count-based vif_lockdown_changed: \(changedLogNew)")
    let changedLogLegacy = LogReader.format("{\"event\":\"vif_lockdown_changed\",\"details\":{\"state\":\"active\",\"ipv4_lower\":true,\"ipv4_upper\":true,\"ipv6_lower\":true,\"ipv6_upper\":true}}")
    try check(changedLogLegacy.contains("Surge VIF 锁定内核路由状态变化") && changedLogLegacy.contains("IPv4 0/1=1，128/1=1，IPv6 ::/1=1，8000::/1=1"),
              "LogReader failed to format legacy vif_lockdown_changed: \(changedLogLegacy)")
    let probeFailedLog = LogReader.format("{\"event\":\"vif_lockdown_probe_failed\",\"message\":\"errno 12\"}")
    try check(probeFailedLog.contains("检测失败") && probeFailedLog.contains("不改变 PF"),
              "LogReader failed to format vif_lockdown_probe_failed")
    let supersededLog = LogReader.format("{\"event\":\"surge_launch_superseded\",\"component\":\"SurgeGate\",\"message\":\"Another Surge running\",\"details\":{\"competing_pids\":[456]}}")
    try check(supersededLog.contains("检测到已有 Surge 运行，转入身份修复"),
              "LogReader failed to format surge_launch_superseded: \(supersededLog)")

    let ownChild = SurgeProcess(pid: 100, startedSeconds: 1_700_000_000, startedMicroseconds: 100)
    let reusedPID = SurgeProcess(pid: 100, startedSeconds: 1_700_000_005, startedMicroseconds: 200)
    let otherSurge = SurgeProcess(pid: 200, startedSeconds: 1_700_000_001, startedMicroseconds: 300)
    try check(!GateSurgeStartupCollision.hasCompetingSurge(appPIDs: [], signedCandidates: []),
              "Empty candidates reported competing Surge")
    try check(!GateSurgeStartupCollision.hasCompetingSurge(appPIDs: [-1, 0, 1], signedCandidates: []),
              "Non-positive/PID-1 values reported competing Surge")
    try check(GateSurgeStartupCollision.hasCompetingSurge(appPIDs: [], signedCandidates: [otherSurge]),
              "Pre-AppKit signed Surge candidate was not detected as competing")
    try check(GateSurgeStartupCollision.hasCompetingSurge(appPIDs: [200], signedCandidates: []),
              "AppKit-visible Surge PID was not detected as competing")
    try check(!GateSurgeStartupCollision.hasCompetingSurge(appPIDs: [100], signedCandidates: [ownChild], ignoringChild: ownChild),
              "Own child Surge was falsely treated as competing")
    try check(GateSurgeStartupCollision.hasCompetingSurge(appPIDs: [100, 200], signedCandidates: [ownChild], ignoringChild: ownChild),
              "Second AppKit Surge alongside own child was missed")
    try check(GateSurgeStartupCollision.hasCompetingSurge(appPIDs: [], signedCandidates: [otherSurge], ignoringChild: ownChild),
              "Different signed Surge PID was missed when ignoring own child")
    try check(GateSurgeStartupCollision.hasCompetingSurge(appPIDs: [100], signedCandidates: [reusedPID], ignoringChild: ownChild),
              "Reused PID with different birth time was not detected as competing")
    print("PASS: Gate VIF Lockdown policy, startup collision detection, menu title and LogReader formatting")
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
        if [ -f '\(dir)/vif-v4' ] && [ "$3" = -net ] && [ "$4" = '0.0.0.0/1' ]; then
          printf '  mask: 128.0.0.0\\n  interface: lo0\\n  flags: <UP,GATEWAY,REJECT,DONE,STATIC>\\n'
        elif [ -f '\(dir)/vif-v4-split' ] && [ "$3" = -net ] && [ "$4" = '64.0.0.0/2' ]; then
          printf '  mask: 192.0.0.0\\n  interface: lo0\\n  flags: <UP,GATEWAY,REJECT,DONE,STATIC>\\n'
        elif [ -f '\(dir)/vif-v4-wrong-mask' ] && [ "$3" = -net ] && [ "$4" = '64.0.0.0/2' ]; then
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
    try "".write(toFile: dir + "/vif-v4-split", atomically: true, encoding: .utf8)
    let warnedSplit = try Command.run("/bin/bash", [scriptPath, "unlock"], timeout: 10)
    try check(warnedSplit.status == 0 && warnedSplit.output.contains("WARNING: Surge VIF Lockdown kernel reject routes"),
              "Unlock missed split IPv4 VIF Lockdown reject route (64.0.0.0/2)")

    try FileManager.default.removeItem(atPath: dir + "/vif-v4-split")
    try "".write(toFile: dir + "/vif-v4-wrong-mask", atomically: true, encoding: .utf8)
    let wrongMask = try Command.run("/bin/bash", [scriptPath, "unlock"], timeout: 10)
    try check(wrongMask.status == 0 && !wrongMask.output.contains("WARNING: Surge VIF Lockdown"),
              "Unlock accepted wrong mask 128.0.0.0 for 64.0.0.0/2")

    try FileManager.default.removeItem(atPath: dir + "/vif-v4-wrong-mask")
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
    print("PASS: surge-guard-action.sh unlock publishes unlocked.json, removes stale status.json and checks split/legacy IPv4 and IPv6 VIF Lockdown routes")
}
