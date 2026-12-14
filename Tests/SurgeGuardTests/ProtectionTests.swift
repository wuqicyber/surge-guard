import Darwin
import Foundation
import SystemConfiguration
import SurgeGuardCore

func protectionTests() throws {
    let key = "State:/Network/Global/IPv6"
    let missing = try Probe.networkDictionary(key, read: { nil }, error: { Int32(kSCStatusNoKey) })
    try check(missing == nil && Policy.ipv6Safe(primaryInterface: missing?["PrimaryInterface"] as? String, surgeInterface: "utun9"),
              "An explicitly absent IPv6 key must remain supported")
    for status in [kSCStatusFailed, kSCStatusNoStoreSession, kSCStatusOK] {
        try rejects { _ = try Probe.networkDictionary(key, read: { nil }, error: { Int32(status) }) }
    }
    for value in ["invalid" as Any, NSNull(), ["PrimaryInterface": 9]] {
        if value is [String: Any] {
            let dictionary = try Probe.networkDictionary(key, read: { value })
            try check(!Policy.ipv6Safe(primaryInterface: dictionary.map { $0["PrimaryInterface"] as? String ?? "" }, surgeInterface: "utun9"),
                      "Malformed IPv6 primary interface became absent")
        } else { try rejects { _ = try Probe.networkDictionary(key, read: { value }) } }
    }
    let empty = try Probe.networkDictionary(key, read: { [:] as [String: Any] })
    try check(!Policy.ipv6Safe(primaryInterface: empty.map { $0["PrimaryInterface"] as? String ?? "" }, surgeInterface: "utun9"),
              "Present empty IPv6 state became a missing route")
    print("PASS: IPv6 store errors and malformed values fail closed; only NoKey means absent")

    for phase in [SystemUpdate.Phase.preparing, .active, .restoring] {
        var record = SystemUpdate(userID: 501, backupID: UUID().uuidString); record.phase = phase
        try check(try SystemUpdate.loadProtectingOnFailure(read: { record }, protect: {
            throw GuardError("Valid maintenance unexpectedly re-armed protection")
        }) == record, "Valid maintenance did not preserve its phase")
    }
    for blockFails in [false, true] {
        var steps: [String] = []
        do {
            _ = try SystemUpdate.loadProtectingOnFailure(read: { throw GuardError("corrupt checkpoint") }, protect: {
                steps.append("restore_boot_anchor"); steps.append("repair_attachment"); steps.append("block")
                if blockFails { throw GuardError("attachment unavailable") }
            })
            throw GuardError("Invalid checkpoint was silently discarded")
        } catch {
            let message = String(describing: error)
            try check(steps == ["restore_boot_anchor", "repair_attachment", "block"] && message.contains("corrupt checkpoint") &&
                      message.contains(blockFails ? "blocking could not be verified: attachment unavailable" : "blocking verified"),
                      "Invalid maintenance skipped repair, lost its error or claimed unverified blocking")
        }
    }
    print("PASS: invalid maintenance attempts attachment repair and blocking without re-arming valid active maintenance")

    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("pf-history-" + UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? FileManager.default.removeItem(at: directory) }
    let path = directory.appendingPathComponent("addresses.json").path
    func fixture(_ addresses: [String], boot: String = SystemClock.bootID) throws {
        let object: [String: Any] = ["version": 1, "boot_id": boot, "addresses": addresses]
        try AtomicFile.write(String(decoding: JSONSerialization.data(withJSONObject: object), as: UTF8.self), to: path, mode: 0o600)
    }
    for _ in 0..<2 {
        try fixture(["192.0.2.10", "2001:db8::1"])
        let firewall = Firewall(historyPath: path)
        var cleared: [String] = []
        try rejects {
            try firewall.clearStates(addresses: { throw GuardError("inventory failed") }) { cleared.append($0) }
        }
        try check(cleared == ["192.0.2.10", "2001:db8::1"], "Replacement firewall forgot boot-bound historical addresses")
    }
    try fixture(["192.0.2.10"], boot: "previous-boot")
    var previousBoot: [String] = []
    try rejects { try Firewall(historyPath: path).clearStates(addresses: { [] }) { previousBoot.append($0) } }
    try check(previousBoot.isEmpty, "Previous-boot addresses became current state cleanup dependencies")
    for addresses in [["192.0.2.1/24"], ["192.0.2.1\u{0}ignored"], ["192.0.2.1", "192.0.2.1"],
                      (1...1025).map({ "2001:db8::" + String($0, radix: 16) })] {
        try fixture(addresses)
        var cleared: [String] = []
        try rejects { try Firewall(historyPath: path).clearStates(addresses: { ["192.0.2.20"] }) { cleared.append($0) } }
        try check(cleared == ["192.0.2.20"], "Invalid history skipped current address cleanup or supplied unsafe pfctl arguments")
    }
    try check(try String(contentsOfFile: path).contains("addresses"), "Failed cleanup discarded its checkpoint")
    print("PASS: replacement firewalls consume bounded boot-bound history; invalid history still permits current-address cleanup")

    let local = Firewall(historyPath: nil)
    try local.setLANTCP([LANTCPBinding(interface: "en0", address: "192.168.1.2")])
    try local.setUSBTCP([USBTCPBinding(interface: "en11", address: "fe80::1234")])
    try local.setAWDLTCP([USBTCPBinding(interface: "awdl0", address: "fe80::abcd")])
    try local.setUSBTCP([])
    var arguments: [[String]] = []
    try rejects { try local.clearRevokedLocalStates { arguments.append($0); throw GuardError("cleanup failed") } }
    arguments = []
    try local.clearRevokedLocalStates { arguments.append($0) }
    try check(Set(arguments) == [["-k", "fe80::1234", "-k", "fe80::/10"], ["-k", "fe80::/10", "-k", "fe80::1234"]] &&
              local.lanTCPBindings.count == 1 && local.awdlTCPBindings.count == 1,
              "USB revocation forgot retry state, revoked LAN/AWDL or cleared unrelated endpoints")
    arguments = []
    try local.clearRevokedLocalStates { arguments.append($0) }
    try check(arguments.isEmpty, "Successful local cleanup replayed pending removals")
    try local.setAWDLTCP([])
    try local.clearRevokedLocalStates { arguments.append($0) }
    try check(Set(arguments) == [["-k", "fe80::abcd", "-k", "fe80::/10"], ["-k", "fe80::/10", "-k", "fe80::abcd"]],
              "AWDL revocation cleared unexpected peers")
    arguments = []
    try local.setLANTCP([])
    try local.clearRevokedLocalStates { arguments.append($0) }
    try check(arguments.count == 6 && arguments.allSatisfy { $0.count == 4 && $0.contains("192.168.1.2") && !$0.contains("0.0.0.0/0") },
              "LAN revocation broadened to public peers or lost a direction")
    print("PASS: local exception removal clears only corresponding peer pairs and retains failed cleanup for retry")

    let lan = LANTCPBinding(interface: "en0", address: "192.168.1.2")
    let usb = USBTCPBinding(interface: "en11", address: "fe80::1234")
    let awdl = USBTCPBinding(interface: "awdl0", address: "fe80::abcd")
    let usbFailure = LocalTCPInventory(addresses: { [] }, lan: { _ in [lan] }, usb: { _ in throw GuardError("USB unavailable") }, awdl: { _ in [awdl] })
    try check(usbFailure.lan == [lan] && usbFailure.usb.isEmpty && usbFailure.awdl == [awdl] &&
              usbFailure.errors == ["usb_tcp_inventory_failed: USB unavailable"],
              "USB inventory failure revoked the valid LAN or AWDL scope")
    let lanFailure = LocalTCPInventory(addresses: { [] }, lan: { _ in throw GuardError("LAN unavailable") }, usb: { _ in [usb] }, awdl: { _ in [awdl] })
    try check(lanFailure.lan.isEmpty && lanFailure.usb == [usb] && lanFailure.awdl == [awdl] && lanFailure.errors.count == 1,
              "LAN inventory failure revoked the verified USB or AWDL scope")
    let awdlFailure = LocalTCPInventory(addresses: { [] }, lan: { _ in [lan] }, usb: { _ in [usb] }, awdl: { _ in throw GuardError("AWDL unavailable") })
    try check(awdlFailure.lan == [lan] && awdlFailure.usb == [usb] && awdlFailure.awdl.isEmpty &&
              awdlFailure.errors == ["awdl_tcp_inventory_failed: AWDL unavailable"],
              "AWDL inventory failure revoked the valid LAN or USB scope")
    let missingInventory = LocalTCPInventory(addresses: { throw GuardError("interfaces unavailable") },
                                            lan: { _ in throw GuardError("should not query") }, usb: { _ in throw GuardError("should not query") },
                                            awdl: { _ in throw GuardError("should not query") })
    try check(missingInventory.lan.isEmpty && missingInventory.usb.isEmpty && missingInventory.awdl.isEmpty &&
              missingInventory.errors == ["interface_inventory_failed: interfaces unavailable"],
              "Failed address enumeration retained a local exception or queried incomplete inventory")
    let warningSnapshot = GuardSnapshot(runId: "fixture", firewallVerifiedUptime: SystemClock.seconds, allowed: true,
                                        configurationMode: "enhanced", readiness: nil, session: nil, reasons: [], localTcpErrors: usbFailure.errors)
    try check(try JSON.decode(GuardSnapshot.self, from: Data(JSON.encode(warningSnapshot).utf8)).localTcpErrors == usbFailure.errors,
              "Local inventory errors disappeared from machine-readable status")
    let localLog = "{\"event\":\"local_tcp_inventory_failed\",\"message\":\"USB unavailable\"}"
    try check(LogReader.format(localLog).contains("公网放行仍由原有 Surge") && LogReader.format(localLog, json: true).contains("USB unavailable"),
              "Local inventory log claimed a public outage or lost the raw error")
    print("PASS: optional LAN/USB failures revoke only their own scope and retain JSON errors")

    let project = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    let recovery = try String(contentsOf: project.appendingPathComponent("integrations/swiftbar/surge-guard-action.sh"))
    var program = recovery.components(separatedBy: "recovery_lock_program='\n")[1].components(separatedBy: "\n'\n")[0]
    let managementPath = directory.appendingPathComponent("management.lock").path
    let lockPath = directory.appendingPathComponent("lock").path
    let marker = directory.appendingPathComponent("must-not-run").path
    let service = directory.appendingPathComponent("launchctl").path
    let pf = directory.appendingPathComponent("pfctl").path
    try "#!/bin/sh\necho 'Could not find service'\nexit 113\n".write(toFile: service, atomically: true, encoding: .utf8)
    try "#!/bin/sh\nif [ \"$3\" = -F ]; then /usr/bin/touch '\(marker)'; fi\n".write(toFile: pf, atomically: true, encoding: .utf8)
    chmod(service, 0o700); chmod(pf, 0o700)
    program = program.replacingOccurrences(of: "/private/var/db/surge-guard", with: directory.path)
        .replacingOccurrences(of: "$> == 0", with: "$> == \(geteuid())")
        .replacingOccurrences(of: "$info[4] == 0", with: "$info[4] == \(geteuid())")
        .replacingOccurrences(of: "+ 20;", with: "+ 0.1;")
        .replacingOccurrences(of: "/bin/launchctl", with: service)
        .replacingOccurrences(of: "/sbin/pfctl", with: pf)
    let recoveryArguments = ["-T", "-MConfig", "-MFcntl=:flock,:DEFAULT,:mode", "-MTime::HiRes=clock_gettime,CLOCK_MONOTONIC,sleep", "-e", program]
    for path in [managementPath, lockPath] {
        let held = try RuntimeLock(taking: open(path, O_CREAT | O_RDWR | O_CLOEXEC, 0o600))
        defer { withExtendedLifetime(held) {} }
        let refused = try Command.run("/usr/bin/perl", recoveryArguments)
        try check(refused.status != 0 && !FileManager.default.fileExists(atPath: marker),
                  "System Perl bypassed a native management/runtime flock and executed a recovery mutation")
    }
    let before = try FileManager.default.attributesOfItem(atPath: managementPath)[.systemFileNumber] as? NSNumber
    _ = try Command.checked("/usr/bin/perl", recoveryArguments)
    let after = try FileManager.default.attributesOfItem(atPath: managementPath)[.systemFileNumber] as? NSNumber
    try check(FileManager.default.fileExists(atPath: marker) && before == after,
              "Independent recovery replaced its lock inode or could not recover after release")
    try FileManager.default.removeItem(atPath: marker)
    chmod(managementPath, 0o644)
    try check(try Command.run("/usr/bin/perl", recoveryArguments).status != 0 && !FileManager.default.fileExists(atPath: marker),
              "Recovery trusted a non-private lock file")
    try FileManager.default.removeItem(atPath: managementPath)
    try FileManager.default.createSymbolicLink(atPath: managementPath, withDestinationPath: lockPath)
    try check(try Command.run("/usr/bin/perl", recoveryArguments).status != 0 && !FileManager.default.fileExists(atPath: marker),
              "Recovery followed a substituted lock symlink")
    print("PASS: system Perl native flock serializes both daemon/management locks, retains inodes and rejects unsafe files")

    let routes = (0..<8).map { RouteCheck(url: "https://example.com/\($0)", requiredGroup: "Proxy") }
    let configuration = Configuration(version: 1, mode: "routes", routeChecks: routes)
    let status = "{\"mode\":\"rule\",\"features\":{\"enhanced-mode\":true}}"
    let route = "{\"rule-policy\":\"Proxy\",\"final\":\"Node\",\"final-type\":\"ss\",\"steps\":[{\"group\":\"Proxy\",\"selected\":\"Node\"}]}"
    let lock = NSLock()
    var active = 0, peak = 0, calls = 0
    let observation = try SessionObservation.collect(configuration: configuration) { arguments in
        lock.lock(); active += 1; calls += 1; peak = max(peak, active); lock.unlock()
        Thread.sleep(forTimeInterval: 0.05)
        lock.lock(); active -= 1; lock.unlock()
        return arguments == ["--raw", "status"] ? status : route
    }
    try check(calls == 9 && peak > 1 && observation.ready && observation.routes.map(\.url) == routes.map(\.url),
              "Route probes ran serially, lost their configured order or changed policy evaluation")
    try rejects {
        _ = try SessionObservation.collect(configuration: configuration) { arguments in
            if arguments.last == routes[3].url { throw GuardError("injected query failure") }
            return arguments == ["--raw", "status"] ? status : route
        }
    }
    try rejects { _ = try SessionObservation.collect(configuration: configuration) { _ in "{}" } }
    print("PASS: bounded concurrent rule queries preserve URL order, configuration binding and fail-closed errors")

    let unavailable = try Command.run("/bin/sh", ["-c", "printf '%s\\n' \"$1\" >&2; exit 1", "fixture",
                                                     "Surge isn't running on the local machine. Use --remote to specify a remote target."])
    let bareUnavailable = try Command.run("/bin/sh", ["-c", "printf '%s\\n' \"$1\" >&2; exit 1", "fixture",
                                                         "Surge isn't running on the local machine."])
    let otherFailure = try Command.run("/bin/sh", ["-c", "printf '%s\\n' 'Invalid controller response' >&2; exit 1"])
    let freshResponse = try Command.run("/usr/bin/printf", ["%s", status])
    let statusArguments = ["--raw", "status"]
    var clock = 100.0
    var budgets: [Double] = []
    var sleeps: [TimeInterval] = []
    let recoveredStatus = try Probe.surgeCLIQuery(statusArguments, now: { clock }, sleep: {
        sleeps.append($0)
        clock += $0
    }) { arguments, timeout in
        try check(arguments == statusArguments, "A retry changed the route probe command")
        budgets.append(timeout)
        clock += 0.25
        return budgets.count < 3 ? unavailable : freshResponse
    }
    try check(recoveredStatus == status && sleeps == [0.025, 0.05] &&
              budgets.count == 3 && abs(budgets[0] - 2.0) < 0.0001 &&
              abs(budgets[1] - 1.725) < 0.0001 && abs(budgets[2] - 1.425) < 0.0001,
              "Transient local controller failures did not recover within the original command budget and stepped backoff")

    clock = 100.0
    budgets = []
    let bareRecovered = try Probe.surgeCLIQuery(statusArguments, now: { clock }, sleep: { clock += $0 }) { _, timeout in
        budgets.append(timeout)
        clock += 0.25
        return budgets.count == 1 ? bareUnavailable : freshResponse
    }
    try check(bareRecovered == status && budgets.count == 2 && abs(budgets[0] - 2.0) < 0.0001 && abs(budgets[1] - 1.725) < 0.0001,
              "Bare local controller unavailability message did not retry within budget")

    for (response, elapsed, expectedCalls) in [(unavailable, 0.25, 3), (unavailable, 1.0, 2), (unavailable, 1.98, 1), (unavailable, 2, 1), (otherFailure, 0.25, 1)] {
        clock = 100
        var attempts = 0
        try rejects {
            _ = try Probe.surgeCLIQuery(statusArguments, now: { clock }, sleep: { clock += $0 }) { _, _ in
                attempts += 1
                clock += elapsed
                return response
            }
        }
        try check(attempts == expectedCalls, "A persistent, expired or unrelated CLI failure was retried outside its bounds")
    }
    print("PASS: local Surge controller retry uses up to two stepped retries within the original query budget or fails closed")

    var cache = RouteSessionCache()
    try check(cache.evaluate(configuration: configuration, now: 100) == ["rule_probe_pending"],
              "Cold route session cache did not start fail-closed")
    let firstGeneration = cache.beginProbe(now: 100.0, force: false)
    try check(firstGeneration != nil && cache.inFlight == 1, "Initial route probe was not dispatched")
    try check(cache.finishProbe(started: 100.0, delivered: 100.1, generation: firstGeneration!,
                                configuration: configuration, result: .success(observation)),
              "Current-generation initial route probe was rejected")
    try check(cache.evaluate(configuration: configuration, now: 100.1).isEmpty && cache.checkedAt == 100.0,
              "Verified ready route session was not accepted")

    let secondGeneration = cache.beginProbe(now: 101.4, force: false)
    try check(secondGeneration == firstGeneration, "Routine refresh unexpectedly bumped probe generation")
    try check(cache.finishProbe(started: 101.4, delivered: 101.7, generation: secondGeneration!,
                                configuration: configuration, result: .failure(GuardError("transient local failure"))),
              "Current-generation failure was dropped")
    try check(cache.session != nil && cache.checkedAt == 100.0 &&
              abs(cache.nextProbe - 102.05) < 1e-9 && cache.failure == "rule_probe_failed: transient local failure",
              "Transient refresh failure discarded or extended the original three-second session budget")
    try check(cache.evaluate(configuration: configuration, now: 102.999).isEmpty,
              "Still-fresh verified session blocked prematurely during transient retry window")
    try check(cache.evaluate(configuration: configuration, now: 103.0) == ["rule_probe_failed: transient local failure"] &&
              cache.session == nil,
              "Retained route session exceeded its original three-second expiry or lost its failure reason")

    let coldFailureGen = cache.beginProbe(now: 103.0, force: false)
    try check(coldFailureGen != nil && cache.finishProbe(started: 103.0, delivered: 105.1, generation: coldFailureGen!,
                                                         configuration: configuration,
                                                         result: .failure(CommandTimeoutError(invocation: "surge-cli", timeout: 2.0))),
              "Post-expiry timeout probe was not processed")
    try check(cache.session == nil && cache.checkedAt == 0 && cache.lastTimedOut && cache.nextProbe >= 105.6,
              "Cold probe timeout failed to clear session or apply timeout backoff")

    let recoveryGen = cache.beginProbe(now: 105.6, force: false)!
    _ = cache.finishProbe(started: 105.6, delivered: 105.7, generation: recoveryGen,
                          configuration: configuration, result: .success(observation))
    let transientGen = cache.beginProbe(now: 107.0, force: false)!
    _ = cache.finishProbe(started: 107.0, delivered: 107.2, generation: transientGen,
                          configuration: configuration, result: .failure(GuardError("temporary socket error")))
    try check(cache.session != nil && cache.checkedAt == 105.6, "Recovery failed to re-establish original expiry tracking")
    var directSession = observation
    directSession.mode = "direct"
    let mismatchGen = cache.beginProbe(now: 107.55, force: false)!
    _ = cache.finishProbe(started: 107.55, delivered: 107.6, generation: mismatchGen,
                          configuration: configuration, result: .success(directSession))
    try check(cache.evaluate(configuration: configuration, now: 107.6) == ["outbound_mode_is_direct"],
              "Non-ready Surge mode observation did not block immediately")
    let failedAfterBlockedGen = cache.beginProbe(now: 109.0, force: false)!
    _ = cache.finishProbe(started: 109.0, delivered: 109.2, generation: failedAfterBlockedGen,
                          configuration: configuration, result: .failure(GuardError("controller error")))
    try check(cache.session == nil && cache.checkedAt == 0,
              "Non-ready route session was wrongly retained across a subsequent probe failure")

    let resetGen = cache.beginProbe(now: 110.0, force: false)!
    _ = cache.finishProbe(started: 110.0, delivered: 110.1, generation: resetGen,
                          configuration: configuration, result: .success(observation))
    let inFlightBeforeForce = cache.beginProbe(now: 111.4, force: false)!
    let forceGen = cache.beginProbe(now: 112.75, force: true)!
    try check(forceGen > inFlightBeforeForce && cache.session != nil && cache.checkedAt == 110.0,
              "Forced network-audit probe failed to advance generation or extended original session freshness")
    try check(!cache.finishProbe(started: 111.4, delivered: 112.85, generation: inFlightBeforeForce,
                                 configuration: configuration, result: .success(observation)),
              "Obsolete generation probe completion was accepted after forced reset")
    _ = cache.finishProbe(started: 112.75, delivered: 112.85, generation: forceGen,
                          configuration: configuration, result: .failure(GuardError("still busy")))
    try check(cache.session != nil && cache.checkedAt == 110.0,
              "Transient forced-probe failure erased a still-valid session before its 3s deadline")
    _ = cache.finishProbe(started: 113.2, delivered: 113.3, generation: cache.beginProbe(now: 113.2, force: false)!,
                          configuration: configuration, result: .failure(GuardError("expired failure")))
    try check(cache.session == nil && cache.checkedAt == 0,
              "Failure delivered at or after the original 3s expiry retained a stale session")
    cache.invalidate()
    try check(cache.session == nil && cache.checkedAt == 0 && cache.failure == "rule_probe_pending",
              "Explicit session invalidation did not clear cached route evidence")
    print("PASS: RouteSessionCache absorbs transient refresh failures within 3s without extending expiry and fails closed otherwise")

    var routeTracker = RouteDecisionLogTracker(nodeOnlyThrottleSeconds: 300)
    let trackerConfig = Configuration(version: 1, mode: "routes",
                                      routeChecks: [RouteCheck(url: "https://example.com", requiredGroup: "Proxy")])
    func sampleSession(mode: String = "rule", group: String = "Proxy", finalNode: String) throws -> SessionObservation {
        let statusJSON = "{\"mode\":\"\(mode)\",\"features\":{\"enhanced-mode\":true}}"
        let routeJSON = "{\"rule-policy\":\"\(group)\",\"final\":\"\(finalNode)\",\"final-type\":\"ss\",\"steps\":[{\"group\":\"\(group)\",\"selected\":\"\(finalNode)\"}]}"
        return try SessionObservation.collect(configuration: trackerConfig) { args in
            args == ["--raw", "status"] ? statusJSON : routeJSON
        }
    }
    try check(routeTracker.observe(session: try sampleSession(finalNode: "NodeA"), now: 10) == .init(suppressedNodeOnlyChanges: 0),
              "Initial route decision was not logged")
    try check(routeTracker.observe(session: try sampleSession(finalNode: "NodeA"), now: 11) == nil,
              "Unchanged route decision logged again")
    try check(routeTracker.observe(session: try sampleSession(finalNode: "NodeB"), now: 12) == nil &&
              routeTracker.observe(session: try sampleSession(finalNode: "NodeC"), now: 13) == nil,
              "Per-connection node rotation was not throttled")
    try check(routeTracker.observe(session: try sampleSession(finalNode: "NodeD"), now: 310) == .init(suppressedNodeOnlyChanges: 2),
              "Throttled node rotation did not flush with suppressed count after window elapsed")
    try check(routeTracker.observe(session: try sampleSession(finalNode: "NodeE"), now: 315) == nil,
              "Subsequent node rotation bypassed throttle window")
    try check(routeTracker.observe(session: try sampleSession(group: "Other", finalNode: "NodeF"), now: 316) == .init(suppressedNodeOnlyChanges: 1),
              "Structural group/readiness change was delayed by node-only throttling")
    try check(routeTracker.observe(session: try sampleSession(mode: "direct", group: "Other", finalNode: "NodeF"), now: 317) == .init(suppressedNodeOnlyChanges: 0),
              "Outbound mode change was delayed by node-only throttling")
    print("PASS: route decision logging emits structural changes immediately and coalesces per-connection node churn")

    try check(SnapshotPublishPolicy.shouldPublish(now: 100, lastPublishedAt: nil, lastPublishedFirewallVerified: nil,
                                                  firewallVerified: 100, changed: false, routesMode: true, sessionChecked: 100),
              "Initial snapshot publish was skipped")
    try check(!SnapshotPublishPolicy.shouldPublish(now: 101.0, lastPublishedAt: 100.05, lastPublishedFirewallVerified: 100.0,
                                                   firewallVerified: 100.0, changed: false, routesMode: true, sessionChecked: 100.95),
              "Routes-mode unchanged 1s tick published prematurely")
    try check(!SnapshotPublishPolicy.shouldPublish(now: 101.50, lastPublishedAt: 100.05, lastPublishedFirewallVerified: 100.0,
                                                   firewallVerified: 100.0, changed: false, routesMode: true, sessionChecked: 100.0,
                                                   lastPublishedSessionChecked: 100.0),
              "Routes-mode published stale sessionChecked before the 1.5s probe finished")
    try check(SnapshotPublishPolicy.shouldPublish(now: 101.55, lastPublishedAt: 100.05, lastPublishedFirewallVerified: 100.0,
                                                  firewallVerified: 100.0, changed: false, routesMode: true, sessionChecked: 101.5,
                                                  lastPublishedSessionChecked: 100.0),
              "Routes-mode steady publish missed the fresh 1.5s probe")
    try check(SnapshotPublishPolicy.shouldPublish(now: 102.05, lastPublishedAt: 100.05, lastPublishedFirewallVerified: 100.0,
                                                  firewallVerified: 100.0, changed: false, routesMode: true, sessionChecked: 101.5,
                                                  lastPublishedSessionChecked: 100.0),
              "Routes-mode steady publish skipped a slow completed probe")
    try check(SnapshotPublishPolicy.shouldPublish(now: 101.55, lastPublishedAt: 100.55, lastPublishedFirewallVerified: 100.55,
                                                  firewallVerified: 100.55, changed: false, routesMode: true, sessionChecked: 101.5,
                                                  lastPublishedSessionChecked: 100.0),
              "Routes-mode delayed a completed 1.5s probe after an out-of-phase 5s PF audit publish")
    try check(!SnapshotPublishPolicy.shouldPublish(now: 100.85, lastPublishedAt: 100.05, lastPublishedFirewallVerified: 100.0,
                                                   firewallVerified: 100.0, changed: false, routesMode: true, sessionChecked: 100.8,
                                                   lastPublishedSessionChecked: 100.0),
              "Routes-mode failed to throttle a forced-probe burst shorter than 1.3s")
    try check(SnapshotPublishPolicy.shouldPublish(now: 101.85, lastPublishedAt: 100.8, lastPublishedFirewallVerified: 100.0,
                                                  firewallVerified: 100.0, changed: false, routesMode: true, sessionChecked: 100.7,
                                                  lastPublishedSessionChecked: 99.6),
              "Routes-mode did not publish a fresh probe immediately when previously published sessionChecked reached 2.2s")
    try check(!SnapshotPublishPolicy.shouldPublish(now: 101.85, lastPublishedAt: 100.8, lastPublishedFirewallVerified: 100.0,
                                                   firewallVerified: 100.0, changed: false, routesMode: true, sessionChecked: 99.6,
                                                   lastPublishedSessionChecked: 99.6),
              "Routes-mode churned disk by republishing an unchanged sessionChecked before the 2.2s heartbeat")
    try check(SnapshotPublishPolicy.shouldPublish(now: 102.05, lastPublishedAt: 100.05, lastPublishedFirewallVerified: 100.0,
                                                  firewallVerified: 100.0, changed: false, routesMode: true, sessionChecked: 102.0),
              "Routes-mode steady publish missed the fresh-probe 2s window")
    try check(SnapshotPublishPolicy.shouldPublish(now: 102.3, lastPublishedAt: 100.05, lastPublishedFirewallVerified: 100.0,
                                                  firewallVerified: 100.0, changed: false, routesMode: true, sessionChecked: 101.5),
              "Routes-mode fallback cap did not publish before 3s session freshness limit")
    try check(!SnapshotPublishPolicy.shouldPublish(now: 103.5, lastPublishedAt: 100.0, lastPublishedFirewallVerified: 100.0,
                                                   firewallVerified: 100.0, changed: false, routesMode: false, sessionChecked: nil) &&
              SnapshotPublishPolicy.shouldPublish(now: 104.0, lastPublishedAt: 100.0, lastPublishedFirewallVerified: 100.0,
                                                  firewallVerified: 100.0, changed: false, routesMode: false, sessionChecked: nil),
              "Enhanced/maintenance publish cadence did not match 4s heartbeat")
    try check(SnapshotPublishPolicy.shouldPublish(now: 105.0, lastPublishedAt: 104.0, lastPublishedFirewallVerified: 100.0,
                                                  firewallVerified: 105.0, changed: false, routesMode: false, sessionChecked: nil),
              "Fresh PF audit update was not published promptly before 8s snapshot expiry")
    var gatePublish = GateStatusPublishTracker(heartbeatSeconds: 5)
    let gateKeyA = GateStatusPublishTracker.SemanticKey(state: "ready", message: "0 application(s) pending", pending: [],
                                                        surge: nil, update: nil, pendingLaunch: nil, systemUpdateId: nil)
    let gateKeyB = GateStatusPublishTracker.SemanticKey(state: "waiting", message: "blocked", pending: [],
                                                        surge: nil, update: nil, pendingLaunch: nil, systemUpdateId: nil)
    try check(gatePublish.shouldPublish(gateKeyA, now: 10), "Initial Gate status publish was skipped")
    gatePublish.recordPublished(gateKeyA, at: 10)
    try check(!gatePublish.shouldPublish(gateKeyA, now: 14.9) && gatePublish.shouldPublish(gateKeyA, now: 15.0) &&
              gatePublish.shouldPublish(gateKeyB, now: 11.0),
              "Gate status heartbeat or immediate state-change publication failed")
    let ephemeralDir = FileManager.default.temporaryDirectory.appendingPathComponent("surge-guard-nosync-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: ephemeralDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: ephemeralDir) }
    let ephemeralPath = ephemeralDir.appendingPathComponent("status.json").path
    try AtomicFile.write("{\"ok\":true}", to: ephemeralPath, mode: 0o644, sync: false)
    var ephemeralStat = stat()
    try check(lstat(ephemeralPath, &ephemeralStat) == 0 && (ephemeralStat.st_mode & 0o777) == 0o644 &&
              String(contentsOfFile: ephemeralPath) == "{\"ok\":true}" &&
              (try FileManager.default.contentsOfDirectory(atPath: ephemeralDir.path)) == ["status.json"],
              "Ephemeral AtomicFile write failed to publish permissions or left staging files")
    print("PASS: snapshot publish policies keep freshness bounds intact while eliminating 1 Hz redundant disk writes")

    var snapshot = GuardSnapshot(runId: "fixture", firewallVerifiedUptime: SystemClock.seconds, allowed: false,
                                 configurationMode: "routes", readiness: nil, session: observation, reasons: [],
                                 sessionCheckedUptime: 100)
    try check(snapshot.sessionFresh(now: 102.999) && !snapshot.sessionFresh(now: 103),
              "Menu route freshness extended the original three-second dispatch budget")
    snapshot.reasons = ["rule_probe_expired"]
    try check(!snapshot.sessionFresh(now: 101), "An explicitly expired result remained current in the menu")
    snapshot.reasons = []
    for started in [Double.nan, .infinity, -1, 104] {
        snapshot.sessionCheckedUptime = started
        try check(!snapshot.sessionFresh(now: 103), "Invalid or future route timing passed menu freshness")
    }
    snapshot.sessionCheckedUptime = 100
    let encoded = try JSON.encode(snapshot)
    let decoded = try JSON.decode(GuardSnapshot.self, from: Data(encoded.utf8))
    try check(decoded.sessionCheckedUptime == 100 && decoded.sessionFresh(now: 101),
              "Route dispatch time was not preserved in status JSON")
    var legacy = try JSONSerialization.jsonObject(with: Data(encoded.utf8)) as! [String: Any]
    legacy.removeValue(forKey: "session_checked_uptime")
    let old = try JSON.decode(GuardSnapshot.self, from: JSONSerialization.data(withJSONObject: legacy))
    try check(old.sessionCheckedUptime == nil && !old.sessionFresh(now: 101),
              "Missing legacy route timing became a fresh route result")
    snapshot.session = nil
    try check(!snapshot.sessionFresh(now: 101), "Missing route results passed menu freshness")
    print("PASS: menu route evidence expires at three seconds and retains uncertainty for legacy or invalid timing")

    try check(Policy.blocked.contains("from (self) port 68 to any port 67 user root tag SG_LINK no state") &&
              Policy.blocked.contains("block return out quick on ! lo0 all ! tagged SG_LINK label \"surge-guard-block\"") &&
              Policy.blocked.contains("block drop in quick on ! lo0 all ! tagged SG_LINK label \"surge-guard-block-in\"") &&
              !Policy.blocked.contains("port 53"), "Blocked PF rules lost fail-fast outbound return, silent inbound drop, or DHCP bounds")
    _ = try Command.checked("/sbin/pfctl", ["-n", "-f", "-"], input: Policy.blocked)
    print("PASS: native PF parses fail-fast outbound block return, silent inbound drop, and root-owned DHCPv4 renewal without opening DNS")

    var earlyTracker = GateEarlyLaunchTracker(maxNudgeAttempts: 2, settleAfterNetworkSeconds: 2, nudgeCooldownSeconds: 10)
    let earlySurge = SurgeProcess(pid: 8888, startedSeconds: 1_000, startedMicroseconds: 0)
    let otherSurge = SurgeProcess(pid: 8889, startedSeconds: 1_001, startedMicroseconds: 0)
    try check(earlyTracker.evaluate(currentSurge: earlySurge, networkReady: true, guardAllowed: false,
                                    tunnelConnected: false, now: 100, wallNow: 1_020) == .none,
              "Untracked Surge triggered an unsolicited Enhanced Mode nudge")
    earlyTracker.trackPreNetworkLaunch(earlySurge)
    try check(earlyTracker.evaluate(currentSurge: earlySurge, networkReady: false, guardAllowed: false,
                                    tunnelConnected: false, now: 100, wallNow: 1_002) == .waitForNetwork,
              "Pre-network Surge did not keep Gate in waiting_network before primary IPv4 arrived")
    try check(earlyTracker.evaluate(currentSurge: earlySurge, networkReady: true, guardAllowed: false,
                                    tunnelConnected: false, now: 101, wallNow: 1_003) == .none,
              "Pre-network Surge nudged immediately on primary network publication without settle window")
    try check(earlyTracker.evaluate(currentSurge: earlySurge, networkReady: true, guardAllowed: false,
                                    tunnelConnected: false, now: 103.5, wallNow: 1_004) == .none,
              "Pre-network Surge nudged while Surge was still inside its 5s startup settle window")
    try check(earlyTracker.evaluate(currentSurge: earlySurge, networkReady: true, guardAllowed: false,
                                    tunnelConnected: false, now: 104, wallNow: 1_006) == .nudgeEnhancedMode(attempt: 1),
              "Pre-network Surge failed to nudge Enhanced Mode once network and startup settled")
    try check(earlyTracker.evaluate(currentSurge: earlySurge, networkReady: true, guardAllowed: false,
                                    tunnelConnected: false, now: 103, wallNow: 1_012) == .none,
              "Backward clock bypassed nudge cooldown")
    try check(earlyTracker.evaluate(currentSurge: earlySurge, networkReady: true, guardAllowed: false,
                                    tunnelConnected: false, now: 110, wallNow: 1_012) == .none,
              "Pre-network nudge bypassed cooldown")
    try check(earlyTracker.evaluate(currentSurge: earlySurge, networkReady: true, guardAllowed: false,
                                    tunnelConnected: false, now: 114, wallNow: 1_016) == .nudgeEnhancedMode(attempt: 2) &&
              earlyTracker.target == nil,
              "Second bounded Enhanced Mode nudge did not fire or failed to clear immediately upon exhaustion")
    try check(earlyTracker.evaluate(currentSurge: earlySurge, networkReady: false, guardAllowed: false,
                                    tunnelConnected: false, now: 115, wallNow: 1_017) == .none,
              "Exhausted pre-network tracker re-entered waiting_network after network drop")
    earlyTracker.trackPreNetworkLaunch(earlySurge)
    try check(earlyTracker.evaluate(currentSurge: earlySurge, networkReady: true, guardAllowed: false,
                                    tunnelConnected: true, now: 140, wallNow: 1_040) == .none && earlyTracker.target == nil,
              "Tracker did not clear once Surge connected its tunnel automatically")
    earlyTracker.trackPreNetworkLaunch(earlySurge)
    try check(earlyTracker.evaluate(currentSurge: otherSurge, networkReady: true, guardAllowed: false,
                                    tunnelConnected: false, now: 145, wallNow: 1_045) == .none && earlyTracker.target == nil,
              "Tracker did not clear after Surge process identity changed")
    let nudgeLog = LogReader.format("{\"component\":\"SurgeGate\",\"event\":\"surge_enhanced_mode_nudged\",\"message\":\"nudged\"}")
    let nudgeFailLog = LogReader.format("{\"component\":\"SurgeGate\",\"event\":\"surge_enhanced_mode_nudge_failed\",\"level\":\"warning\",\"message\":\"failed\"}")
    let runningWaitLog = LogReader.format("{\"component\":\"SurgeGate\",\"event\":\"gate_waiting_network\",\"message\":\"waiting\",\"details\":{\"surge_running\":true}}")
    try check(nudgeLog.contains("已请求开启 Surge 增强模式") && nudgeFailLog.contains("请求开启 Surge 增强模式失败") &&
              runningWaitLog.contains("Surge 已在专用组下启动"),
              "Enhanced mode nudge or pre-network wait events were not formatted accurately in LogReader")
    print("PASS: pre-network Surge claim waits for primary IPv4, nudges Enhanced Mode within strict bounds, and clears once connected or exhausted")

    let maxLAN = (1...64).map { LANTCPBinding(interface: "en0", address: "192.168.1.\($0)") }
    let largeRules = try Policy.blockedRules(lanTCPBindings: maxLAN)
    try check(largeRules.utf8.count > 16_384 && largeRules.utf8.count < 131_072,
              "64 LAN bindings did not exceed the legacy 16 KiB command stdin limit")
    _ = try Command.checked("/sbin/pfctl", ["-n", "-f", "-"], input: largeRules)
    try rejects { _ = try Command.run("/usr/bin/true", [], input: String(repeating: "a", count: 131_072)) }
    print("PASS: Command.run accepts maximum valid LAN PF rulesets via stdin and still rejects oversized input")

    try check(Probe.pcommMayMatch("Surge", name: "Surge") &&
              Probe.pcommMayMatch("com.nssurge.sur", name: "com.nssurge.surge-mac.ne") &&
              Probe.pcommMayMatch("com.nssurge.surg", name: "com.nssurge.surge-mac.ne") &&
              !Probe.pcommMayMatch("", name: "Surge") &&
              !Probe.pcommMayMatch("S", name: "Surge") &&
              !Probe.pcommMayMatch("Su", name: "Surge") &&
              !Probe.pcommMayMatch("co", name: "com.nssurge.surge-mac.ne") &&
              !Probe.pcommMayMatch("com.nssurge", name: "com.nssurge.surge-mac.ne"),
              "Candidate p_comm matching accepted unrelated short prefixes or rejected truncated extension names")
    let freshSurge = SurgeProcess(pid: 4242, startedSeconds: 1_000, startedMicroseconds: 500_000)
    try check(freshSurge.needsStartupSettle(now: 1_000.5) &&
              freshSurge.needsStartupSettle(now: 1_005.4) &&
              !freshSurge.needsStartupSettle(now: 1_005.5) &&
              !freshSurge.needsStartupSettle(now: 999.0) &&
              !freshSurge.needsStartupSettle(now: .nan),
              "Surge startup settle window mishandled fresh, settled or backward-clock timestamps")
    print("PASS: candidate p_comm truncation bounds and Surge startup settle window behave deterministically")

    let retryLog = directory.appendingPathComponent("retry-events.log").path
    let retryLock = directory.appendingPathComponent("retry-events.lock").path
    let heldFD = open(retryLock, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0o600)
    try check(heldFD >= 0 && flock(heldFD, LOCK_EX | LOCK_NB) == 0, "Cannot prepare event lock contention fixture")
    try rejects { try EventFile.append(Data("{\"event\":\"timeout\"}".utf8), to: retryLog, owner: getuid(), lockPath: retryLock, lockTimeout: 0.05) }
    DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + 0.05) { close(heldFD) }
    try EventFile.append(Data("{\"event\":\"recovered\"}".utf8), to: retryLog, owner: getuid(), lockPath: retryLock, lockTimeout: 0.5)
    try check(try String(contentsOfFile: retryLog).contains("\"recovered\""), "EventFile did not recover after brief lock contention")
    print("PASS: EventFile retries bounded lock contention without dropping events and still fails on timeout")

    var sawTypedTimeout = false
    do {
        _ = try Command.run("/bin/sleep", ["2"], timeout: 0.05)
    } catch let timeoutError as CommandTimeoutError {
        sawTypedTimeout = Command.isTimeout(timeoutError) && timeoutError.description.contains("timed out after")
    }
    let syntheticStall = CommandStallError(invocation: "/sbin/pfctl -sr", timeout: 2,
                                           process: StalledProcess(pid: 99999, executable: "/sbin/pfctl", invocation: "/sbin/pfctl -sr"))
    let childTimeoutResult = CommandResult(status: Command.timeoutExitStatus, outputData: Data(),
                                           diagnostics: "warning: transient bootstrap notice\nsurge-guard: /Applications/Surge.app/Contents/Applications/surge-cli --raw status timed out after 2.0s\n")
    let decodedChildTimeout = Probe.decodeSessionProbeTimeout(childTimeoutResult, invocation: "/bin/launchctl asuser 501 surge-guard session-probe 501")
    let foreignExit200 = Probe.decodeSessionProbeTimeout(CommandResult(status: Command.timeoutExitStatus, outputData: Data(),
                                                                       diagnostics: "launchctl: unrelated error\n"),
                                                         invocation: "/bin/launchctl asuser 501 surge-guard session-probe 501")
    let outputExit200 = Probe.decodeSessionProbeTimeout(CommandResult(status: Command.timeoutExitStatus, outputData: Data("{}".utf8),
                                                                      diagnostics: "surge-guard: timed out\n"),
                                                        invocation: "/bin/launchctl asuser 501 surge-guard session-probe 501")
    try check(sawTypedTimeout && Command.isTimeout(syntheticStall) && !Command.isTimeout(GuardError("timed out")) &&
              decodedChildTimeout.map(Command.isTimeout) == true &&
              decodedChildTimeout?.description.hasPrefix("surge-guard: ") == true &&
              foreignExit200 == nil && outputExit200 == nil,
              "Command.isTimeout or cross-process timeout decoding failed to preserve typed timeout semantics")
    print("PASS: Command.run raises typed CommandTimeoutError, decodes exit 200 across session-probe, and avoids substring matching")

    var statusCache = GuardStatusCache(serviceTTL: 5)
    let boot = "boot-cache-fixture"
    let daemonProcess = SurgeProcess(pid: 4321, startedSeconds: 1_000, startedMicroseconds: 10)
    let recycledProcess = SurgeProcess(pid: 4321, startedSeconds: 2_000, startedMicroseconds: 20)
    func makeSnapshot(pid: Int32 = 4321, allowed: Bool = true, uptime: Double = 100,
                      enforcement: String = "persistent_tcp_egress") -> GuardSnapshot {
        var snap = GuardSnapshot(runId: "cache-run", firewallVerifiedUptime: uptime, allowed: allowed,
                                 configurationMode: "routes", readiness: nil, session: nil,
                                 reasons: allowed ? [] : ["blocked_fixture"], enforcement: enforcement)
        snap.bootId = boot
        snap.pid = pid
        snap.checkedUptime = uptime
        return snap
    }
    var clockNow: Double = 100
    var fullReads = 0
    var snapshotDecodes = 0
    var liveProcess: SurgeProcess? = daemonProcess
    var currentStamp = GuardStatusCache.FileStamp(dev: 1, ino: 10, size: 120, mtimeSec: 100, mtimeNsec: 0)
    var diskSnapshot = makeSnapshot(allowed: true, uptime: 100)
    var fullReport = StatusReport(state: "allowed", daemonRunning: true, snapshot: diskSnapshot, reason: "")
    var maintenanceRecord: SystemUpdate? = nil
    func readCachedStatus() -> StatusReport {
        statusCache.read(now: { clockNow },
                         bootID: { boot },
                         readFull: { fullReads += 1; return fullReport },
                         loadSystemUpdate: { maintenanceRecord },
                         readProcess: { _ in liveProcess },
                         verifyFiles: {},
                         statSnapshot: { currentStamp },
                         decodeSnapshot: { snapshotDecodes += 1; return diskSnapshot })
    }
    try check(readCachedStatus().state == "allowed" && fullReads == 1 && snapshotDecodes == 0,
              "Initial GuardStatusCache read did not populate from readFull")
    clockNow = 101
    try check(readCachedStatus().state == "allowed" && fullReads == 1 && snapshotDecodes == 0,
              "Steady-state GuardStatusCache hit still invoked readFull or re-decoded unchanged snapshot")
    clockNow = 102
    currentStamp = GuardStatusCache.FileStamp(dev: 1, ino: 11, size: 128, mtimeSec: 102, mtimeNsec: 0)
    diskSnapshot = makeSnapshot(allowed: false, uptime: 102)
    try check(readCachedStatus().state == "blocked" && fullReads == 1 && snapshotDecodes == 1,
              "GuardStatusCache did not re-decode updated status.json without calling launchctl")
    clockNow = 103
    liveProcess = recycledProcess
    fullReport = StatusReport(state: "allowed", daemonRunning: true, snapshot: makeSnapshot(allowed: true, uptime: 103), reason: "")
    try check(readCachedStatus().state == "allowed" && fullReads == 2,
              "GuardStatusCache reused pinned PID after process birth time changed")
    clockNow = 108.1
    try check(readCachedStatus().state == "allowed" && fullReads == 3,
              "GuardStatusCache did not refresh after 5s service TTL expired")
    clockNow = 107.0
    try check(readCachedStatus().state == "allowed" && fullReads == 4,
              "GuardStatusCache ignored backward monotonic clock")
    clockNow = 108.0
    diskSnapshot = makeSnapshot(allowed: true, uptime: 108, enforcement: "os_update_maintenance")
    currentStamp = GuardStatusCache.FileStamp(dev: 1, ino: 12, size: 140, mtimeSec: 108, mtimeNsec: 0)
    fullReport = StatusReport(state: "unknown", daemonRunning: true, snapshot: diskSnapshot, reason: "system_update_restoration_not_verified")
    try check(readCachedStatus().state == "unknown" && fullReads == 5,
              "GuardStatusCache accepted unverified maintenance snapshot on fast path")
    clockNow = 109.0
    try check(readCachedStatus().state == "unknown" && fullReads == 6,
              "GuardStatusCache cached an unverified unknown status")
    fullReport = StatusReport(state: "allowed", daemonRunning: true, snapshot: makeSnapshot(allowed: true, uptime: 109), reason: "")
    _ = readCachedStatus()
    let readsBeforeMaintenance = fullReads
    maintenanceRecord = SystemUpdate(userID: 501, backupID: UUID().uuidString)
    clockNow = 110.0
    _ = readCachedStatus()
    try check(fullReads == readsBeforeMaintenance + 1,
              "GuardStatusCache did not fall back immediately when system update maintenance appeared")
    print("PASS: GuardStatusCache reuses verified (pid, birthTime) in steady state and fails closed on exit, TTL, expiry or maintenance")

    let gateConfigDir = directory.appendingPathComponent("gate-cache")
    try FileManager.default.createDirectory(at: gateConfigDir, withIntermediateDirectories: true)
    let gateConfigPath = gateConfigDir.appendingPathComponent("gate.json").path
    let firstGateConfig = GateConfiguration.standard
    var secondGateConfig = GateConfiguration.standard
    secondGateConfig.delayBetweenAppsSeconds = 2
    try AtomicFile.write(try JSON.encode(firstGateConfig, pretty: true), to: gateConfigPath, mode: 0o600)
    var gateConfigCache = GateConfigurationCache()
    var gateConfigReads = 0
    func loadCachedGateConfig() throws -> GateConfiguration {
        try gateConfigCache.load(path: gateConfigPath, expectedUID: getuid()) {
            gateConfigReads += 1
            guard let data = try UserPaths.readPrivate(gateConfigPath, maximumBytes: 262_144) else {
                throw GuardError("Missing SurgeGate configuration")
            }
            return try GateConfiguration.decode(data)
        }
    }
    try check(try loadCachedGateConfig() == firstGateConfig && gateConfigReads == 1,
              "GateConfigurationCache did not load initial config")
    try check(try loadCachedGateConfig() == firstGateConfig && gateConfigReads == 1,
              "GateConfigurationCache re-decoded unchanged gate.json")
    try AtomicFile.write(try JSON.encode(secondGateConfig, pretty: true), to: gateConfigPath, mode: 0o600)
    try check(try loadCachedGateConfig() == secondGateConfig && gateConfigReads == 2,
              "GateConfigurationCache missed updated gate.json")
    guard chmod(gateConfigPath, 0o644) == 0 else { throw GuardError("Cannot chmod gate config fixture") }
    try rejects { _ = try loadCachedGateConfig() }
    try check(gateConfigReads == 3, "GateConfigurationCache did not invalidate on unsafe file mode")
    print("PASS: GateConfigurationCache reuses unchanged private gate.json and invalidates on updates or permission drift")

    let advisoryHome = directory.appendingPathComponent("advisory-home")
    let advisoryPrefs = advisoryHome.appendingPathComponent("Library/Preferences")
    let advisoryPlugins = advisoryHome.appendingPathComponent("Plugins")
    try FileManager.default.createDirectory(at: advisoryPrefs, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: advisoryPlugins, withIntermediateDirectories: true)
    let surgePlist = advisoryPrefs.appendingPathComponent("com.nssurge.surge-mac.plist")
    let swiftBarPlist = advisoryPrefs.appendingPathComponent("com.ameba.SwiftBar.plist")
    try PropertyListSerialization.data(fromPropertyList: ["SUAutomaticallyUpdate": true], format: .binary, options: 0).write(to: surgePlist)
    try PropertyListSerialization.data(fromPropertyList: ["PluginDirectory": advisoryPlugins.path + "/"], format: .binary, options: 0).write(to: swiftBarPlist)
    let standalonePlugin = advisoryPlugins.appendingPathComponent("surge-guard.5s.sh")
    let combinedPlugin = advisoryPlugins.appendingPathComponent("combined-menu.30s.sh")
    try "#!/bin/sh\necho guard\n".write(to: standalonePlugin, atomically: true, encoding: .utf8)
    try "#!/bin/sh\n\"$HOME/Library/Application Support/SurgeGuard/bin/surge-guard-menu\" --section\n".write(to: combinedPlugin, atomically: true, encoding: .utf8)
    chmod(standalonePlugin.path, 0o700)
    chmod(combinedPlugin.path, 0o700)
    let detectedAdvisories = DoctorAdvisories.inspect(homeDirectory: advisoryHome.path, expectedUID: getuid())
    try check(Set(detectedAdvisories.map(\.code)) == ["surge_auto_update_enabled", "duplicate_swiftbar_plugin"] &&
              !detectedAdvisories.contains(where: { $0.message.contains("//surge-guard.5s.sh") }),
              "DoctorAdvisories failed to detect Surge auto-update and normalized duplicate SwiftBar plugin")
    chmod(standalonePlugin.path, 0o600)
    try check(Set(DoctorAdvisories.inspect(homeDirectory: advisoryHome.path, expectedUID: getuid()).map(\.code)) == ["surge_auto_update_enabled"],
              "DoctorAdvisories flagged a non-executable disabled surge-guard.5s.sh")
    try PropertyListSerialization.data(fromPropertyList: ["SUAutomaticallyUpdate": false], format: .binary, options: 0).write(to: surgePlist)
    try FileManager.default.removeItem(at: standalonePlugin)
    try check(DoctorAdvisories.inspect(homeDirectory: advisoryHome.path, expectedUID: getuid()).isEmpty,
              "DoctorAdvisories reported false positives on clean local preferences")
    print("PASS: DoctorAdvisories flags Surge SUAutomaticallyUpdate and active duplicate SwiftBar plugins without false positives")
}
