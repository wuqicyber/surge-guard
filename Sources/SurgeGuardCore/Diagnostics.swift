import Foundation
import Darwin

public enum SystemClock {
    public static var seconds: Double {
        var scale = mach_timebase_info_data_t()
        mach_timebase_info(&scale)
        return Double(mach_continuous_time()) * Double(scale.numer) / Double(scale.denom) / 1_000_000_000
    }

    public static func elapsedSeconds(since start: Double, now: Double) -> Int? {
        guard start.isFinite, now.isFinite, start >= 0, now >= start else { return nil }
        return Int(exactly: (now - start).rounded(.down))
    }

    public static var bootID: String {
        var size = 0
        guard sysctlbyname("kern.bootsessionuuid", nil, &size, nil, 0) == 0, size > 1 else { return "" }
        var bytes = [CChar](repeating: 0, count: size)
        guard sysctlbyname("kern.bootsessionuuid", &bytes, &size, nil, 0) == 0 else { return "" }
        return String(cString: bytes)
    }
}

public struct GuardSnapshot: Codable {
    public var version = 1
    public var bootId: String
    public var runId: String
    public var pid: Int32
    public var checkedAt: Date
    public var checkedUptime: Double
    public var firewallVerifiedUptime: Double
    public var allowed: Bool
    public var configurationMode: String
    public var readiness: Readiness?
    public var session: SessionObservation?
    public var sessionCheckedUptime: Double?
    public var reasons: [String]
    public var enforcement = "surge_readiness_gate"
    public var lanTcpEnabled: Bool?
    public var lanTcpBindings: [LANTCPBinding]?
    public var usbTcpBindings: [USBTCPBinding]?
    public var awdlTcpBindings: [USBTCPBinding]?
    public var localTcpErrors: [String]?
    public var capabilities: [String]? = ["os_update_v1"]
    public var systemUpdateId: UUID?
    public var vifLockdown: VIFLockdownStatus?

    public init(runId: String, firewallVerifiedUptime: Double, allowed: Bool, configurationMode: String,
                readiness: Readiness?, session: SessionObservation?, reasons: [String],
                enforcement: String = "surge_readiness_gate", lanTcpEnabled: Bool? = nil, lanTcpBindings: [LANTCPBinding]? = nil,
                systemUpdateId: UUID? = nil, usbTcpBindings: [USBTCPBinding]? = nil, localTcpErrors: [String]? = nil,
                sessionCheckedUptime: Double? = nil, awdlTcpBindings: [USBTCPBinding]? = nil,
                vifLockdown: VIFLockdownStatus? = nil) {
        bootId = SystemClock.bootID
        self.runId = runId
        pid = getpid()
        checkedAt = Date()
        checkedUptime = SystemClock.seconds
        self.firewallVerifiedUptime = firewallVerifiedUptime
        self.allowed = allowed
        self.configurationMode = configurationMode
        self.readiness = readiness
        self.session = session
        self.sessionCheckedUptime = sessionCheckedUptime
        self.reasons = reasons
        self.enforcement = enforcement
        // Old readers must reject maintenance instead of reporting its empty rules as blocked.
        version = enforcement == "os_update_maintenance" ? 2 : 1
        self.lanTcpEnabled = lanTcpEnabled
        self.lanTcpBindings = lanTcpBindings
        self.systemUpdateId = systemUpdateId
        self.usbTcpBindings = usbTcpBindings
        self.awdlTcpBindings = awdlTcpBindings
        self.localTcpErrors = localTcpErrors
        self.vifLockdown = vifLockdown
    }

    public func fresh(boot: String = SystemClock.bootID, now: Double = SystemClock.seconds) -> Bool {
        !boot.isEmpty && version == (enforcement == "os_update_maintenance" ? 2 : 1) &&
            bootId == boot && checkedUptime <= now && now - checkedUptime < 8 &&
            firewallVerifiedUptime <= now && now - firewallVerifiedUptime < 8
    }

    public func sessionFresh(now: Double = SystemClock.seconds) -> Bool {
        guard session != nil, let started = sessionCheckedUptime,
              started.isFinite, started >= 0, now >= started, now - started < 3 else { return false }
        return !reasons.contains(where: { $0.hasPrefix("rule_probe_") })
    }
}

public enum SnapshotPublishPolicy {
    public static func shouldPublish(now: Double,
                                     lastPublishedAt: Double?,
                                     lastPublishedFirewallVerified: Double?,
                                     firewallVerified: Double,
                                     changed: Bool,
                                     routesMode: Bool,
                                     sessionChecked: Double?,
                                     lastPublishedSessionChecked: Double? = nil) -> Bool {
        if changed || lastPublishedAt == nil { return true }
        let elapsed = now - lastPublishedAt!
        if elapsed < 0 { return true }
        if let lastPF = lastPublishedFirewallVerified,
           firewallVerified > lastPF,
           now - lastPF >= 4.5 {
            return true
        }
        if routesMode, let checked = sessionChecked, now >= checked {
            if let publishedChecked = lastPublishedSessionChecked {
                if checked > publishedChecked,
                   checked - publishedChecked >= 1.3 || now - publishedChecked >= 2.2 {
                    return true
                }
                return elapsed >= 2.2
            }
            if elapsed >= 1.3 && now - checked < 0.5 { return true }
            return elapsed >= 2.2
        }
        return elapsed >= 4.0
    }
}

public struct StatusReport: Codable {
    public var state: String
    public var daemonRunning: Bool
    public var snapshot: GuardSnapshot?
    public var reason: String
    public var systemUpdate: SystemUpdate?

    public init(state: String, daemonRunning: Bool, snapshot: GuardSnapshot?, reason: String, systemUpdate: SystemUpdate? = nil) {
        self.state = state
        self.daemonRunning = daemonRunning
        self.snapshot = snapshot
        self.reason = reason
        self.systemUpdate = systemUpdate
    }

    public var firewallVerified: Bool {
        daemonRunning && ["allowed", "blocked"].contains(state) && snapshot?.fresh() == true &&
            snapshot?.enforcement != "os_update_maintenance"
    }

    public var maintenanceVerified: Bool {
        daemonRunning && state == "maintenance" && snapshot?.fresh() == true &&
            snapshot?.enforcement == "os_update_maintenance" && systemUpdate?.phase == .active &&
            snapshot?.systemUpdateId == systemUpdate?.id
    }

    public func withSystemUpdate(_ record: SystemUpdate?) -> StatusReport {
        var report = self
        report.systemUpdate = record
        if record?.phase == .active {
            if daemonRunning, snapshot?.fresh() == true, snapshot?.enforcement == "os_update_maintenance",
               snapshot?.systemUpdateId == record?.id, ["allowed", "blocked", "maintenance"].contains(state) {
                report.state = "maintenance"
                report.reason = "system_update_maintenance: protection suspended; all applications may connect directly"
            } else {
                report.state = "unknown"
                report.reason = "system_update_maintenance_unverified: " + reason
            }
        } else if snapshot?.enforcement == "os_update_maintenance" {
            report.state = "unknown"
            report.reason = "system_update_restoration_not_verified"
        }
        return report
    }

    public var stoppedExplanation: String {
        state == "unlocked" ? "已记录本次启动期间的手动解除保护；当前 PF 规则需重新核验" :
            "守护已停止；遗留 PF 规则和当前联网状态未经核验"
    }

    public static func read() -> StatusReport {
        let maintenance: SystemUpdate?
        do { maintenance = try SystemUpdate.load() }
        catch { return StatusReport(state: "unknown", daemonRunning: false, snapshot: nil, reason: "system_update_invalid: \(error)") }
        let service: CommandResult
        let serviceRunning: Bool
        do {
            service = try Command.run("/bin/launchctl", ["print", "system/" + Paths.label])
            serviceRunning = try self.serviceRunning(service)
        } catch {
            return StatusReport(state: "unknown", daemonRunning: false, snapshot: nil, reason: "service_query_failed: \(error)").withSystemUpdate(maintenance)
        }
        if maintenance == nil, !serviceRunning, let marker = try? readUnlockMarker(), marker == SystemClock.bootID, !marker.isEmpty {
            return StatusReport(state: "unlocked", daemonRunning: false, snapshot: nil, reason: "manual_unlock_until_start_or_reboot")
        }
        do {
            try RootFiles.verify(Paths.publicState, directory: true)
            try RootFiles.verify(Paths.snapshot)
            let snapshot = try JSON.decode(GuardSnapshot.self, from: Data(contentsOf: URL(fileURLWithPath: Paths.snapshot)))
            return diagnoseConfiguration(try evaluate(service: service, snapshot: snapshot).withSystemUpdate(maintenance))
        } catch {
            return diagnoseConfiguration(StatusReport(state: "unknown", daemonRunning: serviceRunning, snapshot: nil, reason: "status_unavailable: \(error)").withSystemUpdate(maintenance))
        }
    }

    private static func diagnoseConfiguration(_ report: StatusReport) -> StatusReport {
        guard report.systemUpdate == nil, ["unknown", "stopped"].contains(report.state),
              (try? RootFiles.verify(Paths.pfConfig)) != nil,
              let file = try? FileHandle(forReadingFrom: URL(fileURLWithPath: Paths.pfConfig)) else { return report }
        defer { try? file.close() }
        guard let data = try? file.read(upToCount: 65_537), data.count <= 65_536,
              let config = String(data: data, encoding: .utf8) else { return report }
        return report.diagnosingConfiguration(config)
    }

    public func diagnosingConfiguration(_ config: String) -> StatusReport {
        guard ["unknown", "stopped"].contains(state) else { return self }
        var result = self
        do {
            let base = try Policy.removingAttachment(from: config)
            if base == config {
                result.reason = "pf_attachment_missing: managed disk configuration is missing; " + reason
            }
        } catch {
            result.reason = "pf_attachment_invalid: \(error); " + reason
        }
        return result
    }

    public static func evaluate(service: CommandResult, snapshot: GuardSnapshot) throws -> StatusReport {
        guard let pid = try servicePID(service) else {
            return StatusReport(state: "stopped", daemonRunning: false, snapshot: snapshot, reason: "daemon_not_running")
        }
        guard pid == snapshot.pid else {
            return StatusReport(state: "unknown", daemonRunning: true, snapshot: snapshot, reason: "status_process_mismatch")
        }
        guard snapshot.fresh() else {
            return StatusReport(state: "unknown", daemonRunning: true, snapshot: snapshot, reason: "status_or_pf_audit_expired")
        }
        return StatusReport(state: snapshot.allowed ? "allowed" : "blocked", daemonRunning: true,
                            snapshot: snapshot, reason: snapshot.reasons.joined(separator: "; "))
    }

    public static func serviceLoaded(_ service: CommandResult) throws -> Bool {
        _ = try serviceRunning(service)
        return service.status == 0
    }

    public static func serviceRunning(_ service: CommandResult, pid: Int32? = nil) throws -> Bool {
        guard let actual = try servicePID(service) else { return false }
        return pid.map { $0 == actual } ?? true
    }

    public static func servicePID(_ service: CommandResult) throws -> Int32? {
        guard service.status == 0 else {
            if service.status == 113 && service.combined.contains("Could not find service") { return nil }
            throw GuardError("launchctl status \(service.status): \(service.combined.trimmingCharacters(in: .whitespacesAndNewlines))")
        }
        let lines = try topLevelLaunchctlLines(from: service.output)
        let states = lines.filter { $0.hasPrefix("state = ") }
        guard states.count == 1, states[0].count > "state = ".count else { throw GuardError("Service has no unique state") }
        guard states[0] == "state = running" else { return nil }
        let pids = lines.filter { $0.hasPrefix("pid = ") }
        guard pids.count == 1, let pid = Int32(pids[0].dropFirst(6)), pid > 1 else {
            throw GuardError("Running service has no unique valid PID")
        }
        return pid
    }

    private static func topLevelLaunchctlLines(from output: String) throws -> [String] {
        let rawLines = output.split(separator: "\n", omittingEmptySubsequences: false)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        guard let first = rawLines.first else { return [] }
        let hasOuterBlock = first.hasSuffix(" = {") && !first.hasPrefix("=")
        var depth = 0
        var closedOuter = false
        var topLevel: [String] = []
        for (index, line) in rawLines.enumerated() {
            if closedOuter { throw GuardError("Unexpected trailing launchctl output") }
            if hasOuterBlock && index == 0 {
                depth = 1
                continue
            }
            if line == "}" {
                guard depth > 0 else { throw GuardError("Unexpected closing brace in launchctl output") }
                depth -= 1
                if hasOuterBlock && depth == 0 { closedOuter = true }
                continue
            }
            if depth == (hasOuterBlock ? 1 : 0) {
                topLevel.append(line)
            }
            if line.hasSuffix(" = {") || line.hasSuffix(" => {") || line == "{" {
                depth += 1
            }
        }
        guard depth == 0, !hasOuterBlock || closedOuter else {
            throw GuardError("Unclosed block in launchctl output")
        }
        return topLevel
    }

    private static func readUnlockMarker() throws -> String {
        try RootFiles.verify(Paths.publicState, directory: true)
        try RootFiles.verify(Paths.unlockMarker)
        let data = try Data(contentsOf: URL(fileURLWithPath: Paths.unlockMarker))
        let object = try JSONSerialization.jsonObject(with: data) as? [String: String]
        return object?["boot_id"] ?? ""
    }
}

/// Steady-state status cache pinned to the verified daemon `(pid, birthTime)` for `serviceTTL`; falls back to full verification on exit, expiry, or maintenance.
public struct GuardStatusCache {
    public struct FileStamp: Equatable {
        public let dev: dev_t
        public let ino: ino_t
        public let size: off_t
        public let mtimeSec: Int
        public let mtimeNsec: Int

        public init(dev: dev_t, ino: ino_t, size: off_t, mtimeSec: Int, mtimeNsec: Int) {
            self.dev = dev
            self.ino = ino
            self.size = size
            self.mtimeSec = mtimeSec
            self.mtimeNsec = mtimeNsec
        }
    }

    public let serviceTTL: Double
    private var verifiedService: (process: SurgeProcess, verifiedAt: Double)?
    private var snapshotStamp: FileStamp?
    private var cachedSnapshot: GuardSnapshot?

    public init(serviceTTL: Double = 5) {
        self.serviceTTL = serviceTTL
    }

    public mutating func invalidate() {
        verifiedService = nil
        snapshotStamp = nil
        cachedSnapshot = nil
    }

    public mutating func read(now: () -> Double = { SystemClock.seconds },
                              bootID: () -> String = { SystemClock.bootID },
                              readFull: () -> StatusReport = { StatusReport.read() },
                              loadSystemUpdate: () throws -> SystemUpdate? = { try SystemUpdate.load() },
                              readProcess: (pid_t) throws -> SurgeProcess? = { try SurgeProcess.read(pid: $0) },
                              verifyFiles: () throws -> Void = {
                                  try RootFiles.verify(Paths.publicState, directory: true)
                                  try RootFiles.verify(Paths.snapshot)
                              },
                              statSnapshot: () -> FileStamp? = { Self.readFileStamp(at: Paths.snapshot) },
                              decodeSnapshot: () throws -> GuardSnapshot = {
                                  try JSON.decode(GuardSnapshot.self, from: Data(contentsOf: URL(fileURLWithPath: Paths.snapshot)))
                              }) -> StatusReport {
        let currentNow = now()
        let currentBoot = bootID()
        if let service = verifiedService,
           currentNow >= service.verifiedAt,
           currentNow - service.verifiedAt < serviceTTL {
            let noMaintenance: Bool
            do { noMaintenance = try loadSystemUpdate() == nil }
            catch { noMaintenance = false }
            if noMaintenance,
               (try? readProcess(service.process.pid)) == service.process,
               (try? verifyFiles()) != nil {
                let stamp = statSnapshot()
                let snapshot: GuardSnapshot?
                if let stamp, stamp == snapshotStamp, let cachedSnapshot {
                    snapshot = cachedSnapshot
                } else if let decoded = try? decodeSnapshot() {
                    if let stamp, stamp == statSnapshot() {
                        snapshotStamp = stamp
                        cachedSnapshot = decoded
                    } else {
                        snapshotStamp = nil
                        cachedSnapshot = nil
                    }
                    snapshot = decoded
                } else {
                    snapshot = nil
                }
                if let snapshot,
                   snapshot.pid == service.process.pid,
                   snapshot.enforcement != "os_update_maintenance",
                   snapshot.fresh(boot: currentBoot, now: currentNow) {
                    return StatusReport(state: snapshot.allowed ? "allowed" : "blocked",
                                        daemonRunning: true,
                                        snapshot: snapshot,
                                        reason: snapshot.reasons.joined(separator: "; "))
                }
            }
            invalidate()
        }
        let preStamp = statSnapshot()
        let report = readFull()
        let postNow = now()
        if report.systemUpdate == nil,
           report.daemonRunning,
           ["allowed", "blocked"].contains(report.state),
           let snapshot = report.snapshot,
           snapshot.enforcement != "os_update_maintenance",
           snapshot.fresh(boot: currentBoot, now: postNow),
           let process = try? readProcess(snapshot.pid) {
            verifiedService = (process, postNow)
            let postStamp = statSnapshot()
            if let preStamp, preStamp == postStamp {
                snapshotStamp = postStamp
                cachedSnapshot = snapshot
            } else {
                snapshotStamp = nil
                cachedSnapshot = nil
            }
        } else {
            invalidate()
        }
        return report
    }

    public static func readFileStamp(at path: String) -> FileStamp? {
        var info = stat()
        guard lstat(path, &info) == 0, info.st_mode & S_IFMT == S_IFREG else { return nil }
        return FileStamp(dev: info.st_dev, ino: info.st_ino, size: info.st_size,
                         mtimeSec: info.st_mtimespec.tv_sec, mtimeNsec: info.st_mtimespec.tv_nsec)
    }
}

public struct DoctorAdvisory: Codable, Equatable {
    public let code: String
    public let message: String

    public init(code: String, message: String) {
        self.code = code
        self.message = message
    }
}

public enum DoctorAdvisories {
    private static let maxInspectBytes = 262_144
    private static let maxDirectoryEntries = 256

    public static func inspect(homeDirectory: String, expectedUID: uid_t? = nil) -> [DoctorAdvisory] {
        let preferences = normalizeDirectory(homeDirectory) + "/Library/Preferences"
        return inspect(surgePreferencesPath: preferences + "/com.nssurge.surge-mac.plist",
                       swiftBarPreferencesPath: preferences + "/com.ameba.SwiftBar.plist",
                       homeDirectory: homeDirectory,
                       expectedUID: expectedUID)
    }

    public static func inspect(surgePreferencesPath: String,
                               swiftBarPreferencesPath: String,
                               homeDirectory: String,
                               expectedUID: uid_t? = nil) -> [DoctorAdvisory] {
        var advisories: [DoctorAdvisory] = []
        if let surgePrefs = readPropertyList(at: surgePreferencesPath, expectedUID: expectedUID),
           (surgePrefs["SUAutomaticallyUpdate"] as? Bool) == true {
            advisories.append(DoctorAdvisory(
                code: "surge_auto_update_enabled",
                message: "Surge SUAutomaticallyUpdate is enabled; silent Sparkle updates can relaunch Surge outside _surge_guard while Gate is active. Disable automatic install and run surge-gate update-pause before updating Surge."
            ))
        }
        if let swiftBarPrefs = readPropertyList(at: swiftBarPreferencesPath, expectedUID: expectedUID),
           let rawDirectory = swiftBarPrefs["PluginDirectory"] as? String,
           !rawDirectory.isEmpty {
            let pluginDirectory = normalizeDirectory(expandTilde(rawDirectory, homeDirectory: normalizeDirectory(homeDirectory)))
            if let duplicate = duplicateSwiftBarPlugins(in: pluginDirectory, expectedUID: expectedUID) {
                advisories.append(DoctorAdvisory(
                    code: "duplicate_swiftbar_plugin",
                    message: "SwiftBar plugin directory contains both standalone \(duplicate.standalone) and combined \(duplicate.combined) calling surge-guard-menu; remove or move the standalone plugin to avoid duplicate menu bars and redundant polling."
                ))
            }
        }
        return advisories
    }

    private static func normalizeDirectory(_ path: String) -> String {
        var normalized = path
        while normalized.count > 1 && normalized.hasSuffix("/") {
            normalized.removeLast()
        }
        return normalized
    }

    private static func expandTilde(_ path: String, homeDirectory: String) -> String {
        if path == "~" { return homeDirectory }
        if path.hasPrefix("~/") { return homeDirectory + String(path.dropFirst()) }
        return path
    }

    private static func readRegularFile(at path: String, expectedUID: uid_t?) -> Data? {
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard fd >= 0 else { return nil }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? handle.close() }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
              expectedUID.map({ info.st_uid == $0 }) ?? true,
              info.st_size >= 0, info.st_size <= Int64(maxInspectBytes) else { return nil }
        guard let data = try? handle.read(upToCount: maxInspectBytes + 1), data.count <= maxInspectBytes else { return nil }
        return data
    }

    private static func readPropertyList(at path: String, expectedUID: uid_t?) -> [String: Any]? {
        guard let data = readRegularFile(at: path, expectedUID: expectedUID),
              let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any] else {
            return nil
        }
        return plist
    }

    private static func duplicateSwiftBarPlugins(in directory: String, expectedUID: uid_t?) -> (standalone: String, combined: String)? {
        var dirInfo = stat()
        guard lstat(directory, &dirInfo) == 0, dirInfo.st_mode & S_IFMT == S_IFDIR,
              expectedUID.map({ dirInfo.st_uid == $0 }) ?? true else { return nil }
        let standaloneName = "surge-guard.5s.sh"
        let standalonePath = directory + "/" + standaloneName
        var standaloneInfo = stat()
        guard lstat(standalonePath, &standaloneInfo) == 0,
              standaloneInfo.st_mode & S_IFMT == S_IFREG,
              standaloneInfo.st_mode & 0o111 != 0,
              expectedUID.map({ standaloneInfo.st_uid == $0 }) ?? true else { return nil }
        guard let entries = try? FileManager.default.contentsOfDirectory(atPath: directory) else { return nil }
        for name in entries.sorted().prefix(maxDirectoryEntries) {
            guard name != standaloneName, !name.hasPrefix(".") else { continue }
            let candidate = directory + "/" + name
            var info = stat()
            guard lstat(candidate, &info) == 0,
                  info.st_mode & S_IFMT == S_IFREG,
                  info.st_mode & 0o111 != 0,
                  expectedUID.map({ info.st_uid == $0 }) ?? true else { continue }
            guard let data = readRegularFile(at: candidate, expectedUID: expectedUID),
                  let text = String(data: data, encoding: .utf8),
                  text.contains("surge-guard-menu") else { continue }
            return (standalonePath, candidate)
        }
        return nil
    }
}

public enum EventLog {
    public static func write(_ event: String, level: String = "info", message: String, details: [String: Any] = [:]) {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let timestamp = formatter.string(from: Date())
        let record: [String: Any] = ["time": timestamp, "component": "SurgeGuard", "level": level, "event": event,
                                     "pid": getpid(), "boot_id": SystemClock.bootID, "monotonic_uptime": SystemClock.seconds,
                                     "message": message, "details": details]
        guard let data = try? JSONSerialization.data(withJSONObject: record, options: [.sortedKeys, .withoutEscapingSlashes]) else { return }
        let line = String(decoding: data, as: UTF8.self) + "\n"
        NSLog("surge-guard: %@", line)
        guard geteuid() == 0 else { return }
        do {
            try RootFiles.prepareRuntime()
            try EventFile.append(data, to: Paths.eventsLog, owner: 0, lockPath: Paths.runtime + "/events.lock")
        } catch { NSLog("surge-guard: LOGGING ERROR: %@", String(describing: error)) }
    }
}
