import Foundation
import Darwin
import Security
import SystemConfiguration

public struct CommandResult {
    public let status: Int32
    public let outputData: Data
    public var output: String { String(decoding: outputData, as: UTF8.self) }
    public let diagnostics: String
    public var combined: String { output + diagnostics }

    public init(status: Int32, outputData: Data, diagnostics: String) {
        self.status = status
        self.outputData = outputData
        self.diagnostics = diagnostics
    }

    fileprivate func checkedOutput(_ invocation: String) throws -> String {
        guard status == 0 else { throw GuardError("\(invocation) failed: \(combined.trimmingCharacters(in: .whitespacesAndNewlines))") }
        return output
    }
}

public final class StalledProcess: @unchecked Sendable {
    public let pid: pid_t
    public let executable: String
    public let invocation: String
    private let lock = NSLock()
    private var reaped = false
    private var handlers: [() -> Void] = []

    public init(pid: pid_t, executable: String, invocation: String) {
        self.pid = pid
        self.executable = executable
        self.invocation = invocation
    }

    public var isReaped: Bool {
        lock.lock()
        defer { lock.unlock() }
        return reaped
    }

    public func onReap(_ handler: @escaping () -> Void) {
        lock.lock()
        if reaped {
            lock.unlock()
            handler()
            return
        }
        handlers.append(handler)
        lock.unlock()
    }

    public func markReaped() {
        lock.lock()
        guard !reaped else {
            lock.unlock()
            return
        }
        reaped = true
        let pending = handlers
        handlers.removeAll()
        lock.unlock()
        pending.forEach { $0() }
    }
}

public struct CommandTimeoutError: Error, CustomStringConvertible {
    public let invocation: String
    public let timeout: TimeInterval
    public let message: String?

    public init(invocation: String, timeout: TimeInterval, message: String? = nil) {
        self.invocation = invocation
        self.timeout = timeout
        self.message = message
    }

    public var description: String {
        message ?? "\(invocation) timed out after \(timeout)s"
    }
}

public struct CommandStallError: Error, CustomStringConvertible {
    public let invocation: String
    public let timeout: TimeInterval
    public let process: StalledProcess

    public init(invocation: String, timeout: TimeInterval, process: StalledProcess) {
        self.invocation = invocation
        self.timeout = timeout
        self.process = process
    }

    public var description: String {
        "\(invocation) timed out after \(timeout)s (unreaped child pid \(process.pid))"
    }
}

public enum Command {
    // Outside POSIX errno (<= 106), launchd error codes, and signal exits (128 + signal).
    public static let timeoutExitStatus: Int32 = 200

    public static func isTimeout(_ error: Error) -> Bool {
        error is CommandTimeoutError || error is CommandStallError
    }

    // Own the child group and keep its leader unreaped until cleanup, so its PID cannot be reused.
    public static func run(_ executable: String, _ arguments: [String],
                           input: String? = nil, timeout: TimeInterval = 2) throws -> CommandResult {
        guard !([executable] + arguments).contains(where: { $0.utf8.contains(0) }) else {
            throw GuardError("Command executable and arguments must not contain NUL characters")
        }
        guard (input?.utf8.count ?? 0) < 131_072, timeout.isFinite, timeout > 0 else {
            throw GuardError("Invalid command input or timeout")
        }
        let invocation = ([executable] + arguments).joined(separator: " ")
        let output = Pipe(), errors = Pipe(), stdin = Pipe()
        let handles = [output.fileHandleForReading, output.fileHandleForWriting,
                       errors.fileHandleForReading, errors.fileHandleForWriting,
                       stdin.fileHandleForReading, stdin.fileHandleForWriting]
        defer { handles.forEach { try? $0.close() } }
        let outFD = output.fileHandleForReading.fileDescriptor
        let errFD = errors.fileHandleForReading.fileDescriptor
        let inFD = stdin.fileHandleForWriting.fileDescriptor
        for fd in [outFD, errFD, inFD] {
            guard fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK) == 0 else {
                throw GuardError("Cannot configure command pipe")
            }
        }
        guard fcntl(inFD, F_SETNOSIGPIPE, 1) == 0 else { throw GuardError("Cannot protect command stdin") }
        var actions: posix_spawn_file_actions_t?
        var attributes: posix_spawnattr_t?
        guard posix_spawn_file_actions_init(&actions) == 0 else { throw GuardError("Cannot prepare command file actions") }
        defer { posix_spawn_file_actions_destroy(&actions) }
        guard posix_spawnattr_init(&attributes) == 0 else { throw GuardError("Cannot prepare command attributes") }
        defer { posix_spawnattr_destroy(&attributes) }
        func require(_ code: Int32) throws {
            guard code == 0 else { throw GuardError("Cannot prepare command: errno \(code)") }
        }
        var mask = sigset_t(), defaults = sigset_t()
        sigemptyset(&mask)
        sigfillset(&defaults)
        sigdelset(&defaults, SIGKILL); sigdelset(&defaults, SIGSTOP)
        try require(posix_spawnattr_setsigmask(&attributes, &mask))
        try require(posix_spawnattr_setsigdefault(&attributes, &defaults))
        try require(posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF)))
        try require(posix_spawnattr_setpgroup(&attributes, 0))
        if input != nil {
            try require(posix_spawn_file_actions_adddup2(&actions, stdin.fileHandleForReading.fileDescriptor, STDIN_FILENO))
        } else { try require(posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0)) }
        try require(posix_spawn_file_actions_adddup2(&actions, output.fileHandleForWriting.fileDescriptor, STDOUT_FILENO))
        try require(posix_spawn_file_actions_adddup2(&actions, errors.fileHandleForWriting.fileDescriptor, STDERR_FILENO))
        let argv = ([executable] + arguments).map { strdup($0) } + [nil]
        let environment: [String] = ["PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", "LANG=C"]
        let env = environment.map { strdup($0) } + [nil]
        defer { (argv + env).forEach { free($0) } }
        var pid: pid_t = 0
        let spawned = posix_spawn(&pid, executable, &actions, &attributes, argv, env)
        guard spawned == 0 else { throw GuardError("Cannot launch \(invocation): errno \(spawned)") }
        var childHandled = false
        func cleanupChild() -> StalledProcess? {
            guard !childHandled else { return nil }
            childHandled = true
            kill(-pid, SIGKILL)
            kill(pid, SIGKILL)
            var status: Int32 = 0
            let reapDeadline = SystemClock.seconds + 1
            var reaped = false
            repeat {
                let result = waitpid(pid, &status, WNOHANG)
                if result == pid || (result < 0 && errno == ECHILD) { reaped = true; break }
                usleep(1_000)
            } while SystemClock.seconds < reapDeadline
            guard !reaped else { return nil }
            // A kernel-stalled child must not hold command pipes or the caller indefinitely.
            let stalled = StalledProcess(pid: pid, executable: executable, invocation: invocation)
            let child = pid
            DispatchQueue.global(qos: .utility).async {
                var status: Int32 = 0
                while waitpid(child, &status, 0) < 0 && errno == EINTR {}
                stalled.markReaped()
            }
            return stalled
        }
        defer { _ = cleanupChild() }
        try output.fileHandleForWriting.close()
        try errors.fileHandleForWriting.close()
        try stdin.fileHandleForReading.close()
        let inputBytes = Data((input ?? "").utf8)
        var written = 0, inputClosed = false
        var captures = [Data(), Data()], eof = [false, false]
        var buffer = [UInt8](repeating: 0, count: 8192)
        let deadline = SystemClock.seconds + timeout
        var exitedAt: Double?
        var exitStatus: Int32?
        while true {
            for (index, fd) in [outFD, errFD].enumerated() where !eof[index] {
                for _ in 0..<8 {
                    let count = Darwin.read(fd, &buffer, buffer.count)
                    if count == 0 { eof[index] = true; break }
                    if count < 0 {
                        if errno == EINTR { continue }
                        guard errno == EAGAIN || errno == EWOULDBLOCK else { throw GuardError("Cannot read \(invocation) output: errno \(errno)") }
                        break
                    }
                    // One boundary byte distinguishes a complete 1 MiB log from a truncated tail.
                    guard captures[index].count + count <= 1_048_577 else { throw GuardError("\(invocation) output exceeded limits") }
                    captures[index].append(contentsOf: buffer.prefix(count))
                }
            }
            if !inputClosed {
                if written < inputBytes.count {
                    let count = inputBytes.withUnsafeBytes { Darwin.write(inFD, $0.baseAddress!.advanced(by: written), inputBytes.count - written) }
                    if count > 0 { written += count }
                    else if count < 0, errno != EAGAIN, errno != EWOULDBLOCK, errno != EINTR {
                        throw GuardError("Cannot write \(invocation) input: errno \(errno)")
                    }
                }
                if written == inputBytes.count { try stdin.fileHandleForWriting.close(); inputClosed = true }
            }
            if exitStatus == nil {
                var info = siginfo_t()
                let result = waitid(P_PID, id_t(pid), &info, WEXITED | WNOHANG | WNOWAIT)
                guard result == 0 || errno == EINTR else { throw GuardError("Cannot inspect \(invocation) child: errno \(errno)") }
                if result == 0, info.si_pid == pid {
                    exitedAt = SystemClock.seconds
                    exitStatus = info.si_code == CLD_EXITED ? info.si_status : 128 + info.si_status
                }
            }
            if let exitStatus, eof.allSatisfy({ $0 }) {
                return CommandResult(status: exitStatus, outputData: captures[0],
                                     diagnostics: String(decoding: captures[1], as: UTF8.self))
            }
            let now = SystemClock.seconds
            guard now < deadline else {
                if let stalled = cleanupChild() {
                    throw CommandStallError(invocation: invocation, timeout: timeout, process: stalled)
                }
                throw CommandTimeoutError(invocation: invocation, timeout: timeout)
            }
            if let exitedAt, now - exitedAt >= 1 { throw GuardError("\(invocation) output pipes did not close") }
            var descriptors = [pollfd(fd: eof[0] ? -1 : outFD, events: Int16(POLLIN), revents: 0),
                               pollfd(fd: eof[1] ? -1 : errFD, events: Int16(POLLIN), revents: 0),
                               pollfd(fd: inputClosed ? -1 : inFD, events: Int16(POLLOUT), revents: 0)]
            _ = poll(&descriptors, nfds_t(descriptors.count), 10)
        }
    }

    @discardableResult
    public static func checked(_ executable: String, _ arguments: [String],
                               input: String? = nil, timeout: TimeInterval = 2) throws -> String {
        let result = try run(executable, arguments, input: input, timeout: timeout)
        let invocation = ([executable] + arguments).joined(separator: " ")
        return try result.checkedOutput(invocation)
    }
}

public struct InterfaceAddress: Equatable {
    public let name: String
    public let address: String
    public let up: Bool
    public let loopback: Bool

    public init(name: String, address: String, up: Bool, loopback: Bool) {
        self.name = name
        self.address = address
        self.up = up
        self.loopback = loopback
    }
}

public enum Probe {
    public static let surgeCLI = "/Applications/Surge.app/Contents/Applications/surge-cli"

    public static func consoleUID() throws -> uid_t {
        var uid: uid_t = 0
        guard SCDynamicStoreCopyConsoleUser(nil, &uid, nil) != nil, uid >= 501 else {
            throw GuardError("No interactive user session; waiting for login")
        }
        return uid
    }

    public static func dropPrivileges(to uid: uid_t) throws {
        guard geteuid() == 0, uid == (try consoleUID()), let account = getpwuid(uid) else {
            throw GuardError("Cannot resolve the console user for privilege drop")
        }
        let name = String(cString: account.pointee.pw_name)
        let gid = account.pointee.pw_gid
        guard initgroups(name, Int32(gid)) == 0,
              setgid(gid) == 0, setuid(uid) == 0,
              getuid() == uid, geteuid() == uid else {
            throw GuardError("Cannot enter the console user's unprivileged session")
        }
    }

    public static func session(configuration: Configuration) throws -> SessionObservation {
        guard geteuid() != 0, getuid() == (try consoleUID()) else {
            throw GuardError("Surge CLI queries must run as the console user")
        }
        return try SessionObservation.collect(configuration: configuration) { arguments in
            try surgeCLIQuery(arguments)
        }
    }

    public static func surgeCLIQuery(_ arguments: [String],
                                     timeout: TimeInterval = 2,
                                     retryDelays: [TimeInterval] = [0.025, 0.05],
                                     now: () -> Double = { SystemClock.seconds },
                                     sleep: (TimeInterval) -> Void = { Thread.sleep(forTimeInterval: $0) },
                                     run: ([String], TimeInterval) throws -> CommandResult = {
                                         try Command.run(surgeCLI, $0, timeout: $1)
                                     }) throws -> String {
        guard timeout.isFinite, timeout > 0 else {
            throw GuardError("Invalid Surge CLI query timeout")
        }
        let deadline = now() + timeout
        let invocation = ([surgeCLI] + arguments).joined(separator: " ")
        let unavailable = "Surge isn't running on the local machine."
        var result = try run(arguments, timeout)
        for delay in retryDelays {
            guard result.status != 0 else { return result.output }
            let diagnostic = result.combined.trimmingCharacters(in: .whitespacesAndNewlines)
            // Surge closes internal-controller.sock right after send(), causing ENOTCONN on LOCAL_PEERTOKEN under CPU load.
            guard diagnostic == unavailable || diagnostic == unavailable + " Use --remote to specify a remote target." else {
                return try result.checkedOutput(invocation)
            }
            var remaining = deadline - now()
            guard remaining > 0 else { break }
            if delay > 0 {
                guard remaining > delay else { break }
                sleep(delay)
                remaining = deadline - now()
                guard remaining > 0 else { break }
            }
            result = try run(arguments, remaining)
        }
        return try result.checkedOutput(invocation)
    }

    public static func decodeSessionProbeTimeout(_ result: CommandResult, invocation: String) -> CommandTimeoutError? {
        guard result.status == Command.timeoutExitStatus, result.outputData.isEmpty else { return nil }
        guard let line = result.diagnostics
            .split(separator: "\n")
            .reversed()
            .map({ $0.trimmingCharacters(in: .whitespacesAndNewlines) })
            .first(where: { $0.hasPrefix("surge-guard: ") }) else {
            return nil
        }
        return CommandTimeoutError(invocation: invocation, timeout: 2, message: line)
    }

    public static func privilegedSession(configuration: Configuration, helperPath: String = Paths.binary) throws -> SessionObservation {
        let uid = try consoleUID()
        try RootFiles.verify(helperPath)
        // Enter the user's bootstrap namespace, then drop UID/GID inside our
        // root-owned helper before executing any user-owned Surge code.
        let arguments = ["asuser", String(uid), helperPath, "session-probe", String(uid)]
        let invocation = (["/bin/launchctl"] + arguments).joined(separator: " ")
        let result = try Command.run("/bin/launchctl", arguments, timeout: 3)
        if let timeoutError = decodeSessionProbeTimeout(result, invocation: invocation) {
            throw timeoutError
        }
        let response = try result.checkedOutput(invocation)
        guard uid == (try consoleUID()) else { throw GuardError("Console user changed during rule probe") }
        let observation = try JSON.decode(SessionObservation.self, from: Data(response.utf8))
        guard observation.policyFingerprint == (try configuration.fingerprint()) else {
            throw GuardError("Policy changed during query; run candidate --config checks as the normal user")
        }
        return observation
    }

    public static func addresses(query: (UnsafeMutablePointer<UnsafeMutablePointer<ifaddrs>?>) -> Int32 = getifaddrs) throws -> [InterfaceAddress] {
        var first: UnsafeMutablePointer<ifaddrs>?
        guard query(&first) == 0 else { throw GuardError("Cannot enumerate interface addresses: errno \(errno)") }
        defer { freeifaddrs(first) }
        var result: [InterfaceAddress] = []
        var current = first
        while let item = current {
            defer { current = item.pointee.ifa_next }
            let info = item.pointee
            guard let address = info.ifa_addr,
                  address.pointee.sa_family == UInt8(AF_INET) || address.pointee.sa_family == UInt8(AF_INET6) else { continue }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(address, socklen_t(address.pointee.sa_len), &host,
                              socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 else { throw GuardError("Cannot decode interface address") }
            result.append(InterfaceAddress(name: String(cString: info.ifa_name),
                                           address: String(cString: host).components(separatedBy: "%")[0],
                                           up: info.ifa_flags & UInt32(IFF_UP) != 0,
                                           loopback: info.ifa_flags & UInt32(IFF_LOOPBACK) != 0))
        }
        return result
    }

    public static func trustedSurgePID() throws -> pid_t? {
        var trust = SurgeProcessTrust()
        return try trustedSurgePID(using: &trust)
    }

    /// Resolves the single code-signed Surge PID while reusing caller-owned `(pid, birthTime)` trust cache.
    public static func trustedSurgePID(using trust: inout SurgeProcessTrust) throws -> pid_t? {
        let candidates = try surgeCandidates()
        return try trust.trustedPID(candidates: candidates, validate: surgeSignatureValid, recheck: surgeCandidates)
    }

    public static func surgeCandidates() throws -> [SurgeProcess] {
        try processCandidates(name: "Surge")
    }

    public static func pcommMayMatch(_ command: String, name: String) -> Bool {
        guard !command.isEmpty else { return false }
        if command == name { return true }
        // XNU p_comm truncates long executable names at 15-16 bytes; short names never truncate.
        return name.utf8.count > 15 && command.utf8.count >= 15 && name.hasPrefix(command)
    }

    private static func processCandidates(name: String) throws -> [SurgeProcess] {
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_ALL]
        for _ in 0..<3 {
            var size = 0
            guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > 0, size <= 16 * 1024 * 1024 else {
                throw GuardError("Cannot size native process inventory: errno \(errno)")
            }
            var records = [kinfo_proc](repeating: kinfo_proc(), count: size / MemoryLayout<kinfo_proc>.stride + 64)
            size = records.count * MemoryLayout<kinfo_proc>.stride
            let result = records.withUnsafeMutableBytes { sysctl(&mib, 3, $0.baseAddress, &size, nil, 0) }
            if result != 0, errno == ENOMEM { continue }
            guard result == 0, size > 0, size % MemoryLayout<kinfo_proc>.stride == 0,
                  size <= records.count * MemoryLayout<kinfo_proc>.stride else {
                throw GuardError("Cannot read complete native process inventory: errno \(errno)")
            }
            return try records.prefix(size / MemoryLayout<kinfo_proc>.stride).compactMap { info in
                guard info.kp_proc.p_stat != SZOMB else { return nil }
                let command = withUnsafeBytes(of: info.kp_proc.p_comm) {
                    String(decoding: $0.prefix(while: { $0 != 0 }), as: UTF8.self)
                }
                guard pcommMayMatch(command, name: name) else { return nil }
                if name != command {
                    // p_comm can truncate a system extension's name; resolve it natively.
                    var path = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
                    guard proc_pidpath(info.kp_proc.p_pid, &path, UInt32(path.count)) > 0 else {
                        let failure = errno
                        if try SurgeProcess.read(pid: info.kp_proc.p_pid) == nil { return nil }
                        throw GuardError("Cannot inspect candidate process path: errno \(failure)")
                    }
                    guard URL(fileURLWithPath: String(cString: path)).lastPathComponent == name else { return nil }
                }
                let started = info.kp_proc.p_un.__p_starttime
                return SurgeProcess(pid: info.kp_proc.p_pid, startedSeconds: Int(started.tv_sec),
                                    startedMicroseconds: Int(started.tv_usec))
            }.sorted { $0.pid < $1.pid }
        }
        throw GuardError("Native process inventory changed repeatedly")
    }

    public static func surgeSignatureValid(_ pid: pid_t) -> Bool {
        processSignatureValid(pid, identifier: "com.nssurge.surge-mac")
    }

    private static func processSignatureValid(_ pid: pid_t, identifier: String) -> Bool {
        var requirement: SecRequirement?
        let identity = "anchor apple generic and identifier \"\(identifier)\" and certificate leaf[subject.OU] = \"YCKFLA6N72\""
        guard SecRequirementCreateWithString(identity as CFString, SecCSFlags(rawValue: 0), &requirement) == errSecSuccess,
              let requirement else { return false }
        var code: SecCode?
        let attributes = [kSecGuestAttributePid as String: NSNumber(value: pid)] as CFDictionary
        return SecCodeCopyGuestWithAttributes(nil, attributes, SecCSFlags(rawValue: 0), &code) == errSecSuccess &&
            code.map { SecCodeCheckValidity($0, SecCSFlags(rawValue: 0), requirement) == errSecSuccess } == true
    }

    public static func trustedSurgeRunning() throws -> Bool {
        try trustedSurgePID() != nil
    }

    public static func startupNetworkReady(primaryInterface: String?, addresses: [InterfaceAddress]) -> Bool {
        guard let primaryInterface, !primaryInterface.isEmpty else { return false }
        return addresses.contains { address in
            var ipv4 = in_addr()
            return address.name == primaryInterface && address.up && !address.loopback &&
                !address.address.utf8.contains(0) && inet_pton(AF_INET, address.address, &ipv4) == 1
        }
    }

    public static func startupNetworkReady() throws -> Bool {
        guard let store = SCDynamicStoreCreate(nil, "surge-gate.startup-network" as CFString, nil, nil) else {
            throw GuardError("Cannot open SystemConfiguration store for Surge startup")
        }
        let primary = try networkDictionary("State:/Network/Global/IPv4", read: {
            SCDynamicStoreCopyValue(store, "State:/Network/Global/IPv4" as CFString)
        })
        // A DHCP address alone is insufficient while captive evaluation withholds the primary network.
        return startupNetworkReady(primaryInterface: primary?["PrimaryInterface"] as? String, addresses: try addresses())
    }

    public static func surgeInterface(store: SCDynamicStore? = nil, addresses currentAddresses: [InterfaceAddress]? = nil) throws -> String {
        var trust = SurgeProcessTrust()
        return try surgeInterface(store: store, addresses: currentAddresses, kernelTrust: &trust)
    }

    /// Resolves the verified Surge utun interface, reusing caller-owned dynamic store, address inventory and kernel trust.
    public static func surgeInterface(store: SCDynamicStore? = nil, addresses currentAddresses: [InterfaceAddress]? = nil,
                                      kernelTrust: inout SurgeProcessTrust) throws -> String {
        guard let activeStore = store ?? SCDynamicStoreCreate(nil, "surge-guard.interface" as CFString, nil, nil),
              let primary = SCDynamicStoreCopyValue(activeStore, "State:/Network/Global/IPv4" as CFString) as? [String: Any],
              let interface = primary["PrimaryInterface"] as? String,
              let service = primary["PrimaryService"] as? String,
              try serviceConnection(service, interface: interface, store: activeStore, kernelTrust: &kernelTrust) != nil,
              try (currentAddresses ?? addresses()).contains(where: { $0.name == interface && $0.up && $0.address == "198.18.0.1" }) else {
            throw GuardError("Verified Surge interface is unavailable")
        }
        return interface
    }

    public static func isSurgeService(_ service: String, store: SCDynamicStore) -> Bool {
        guard let primary = SCDynamicStoreCopyValue(store, "State:/Network/Global/IPv4" as CFString) as? [String: Any],
              primary["PrimaryService"] as? String == service,
              let interface = primary["PrimaryInterface"] as? String else { return false }
        return (try? serviceConnection(service, interface: interface, store: store)) != nil
    }

    public static func serviceConnection(_ service: String, interface: String, store: SCDynamicStore) throws -> SurgeServiceConnection? {
        var trust = SurgeProcessTrust()
        return try serviceConnection(service, interface: interface, store: store, kernelTrust: &trust)
    }

    /// Resolves Surge's service or native kernel-tunnel binding while reusing caller-owned extension trust cache.
    public static func serviceConnection(_ service: String, interface: String, store: SCDynamicStore,
                                         kernelTrust: inout SurgeProcessTrust) throws -> SurgeServiceConnection? {
        try serviceConnection(service, interface: interface,
                              read: { key in try networkDictionary(key, read: { SCDynamicStoreCopyValue(store, key as CFString) }) },
                              kernel: { iface in try kernelTunnelBinding(interface: iface, trust: &kernelTrust) })
    }

    // Separate input reads from native attribution so absent, malformed and failed
    // Setup reads cannot be confused in regression fixtures.
    public static func serviceConnection(_ service: String, interface: String,
                                         read: (String) throws -> [String: Any]?,
                                         kernel: (String) throws -> NativeTunnelBinding?) throws -> SurgeServiceConnection? {
        guard !service.isEmpty, !service.utf8.contains(0) else { return nil }
        let setupKey = "Setup:/Network/Service/\(service)/VPN"
        if let vpn = try read(setupKey) {
            return vpn["NEProviderBundleIdentifier"] as? String == "com.nssurge.surge-mac.ne" ? .configured : nil
        }
        guard interface.hasPrefix("utun"), let unit = UInt32(interface.dropFirst(4)),
              "utun\(unit)" == interface else { return nil }
        guard let binding = try kernel(interface), binding.interface == interface else { return nil }
        // Reject a primary-service/interface change during native PID/FD inspection.
        guard try read(setupKey) == nil, let current = try read("State:/Network/Global/IPv4"),
              current["PrimaryService"] as? String == service,
              current["PrimaryInterface"] as? String == interface else { return nil }
        return .kernel(binding)
    }

    private static func kernelTunnelBinding(interface: String, trust: inout SurgeProcessTrust) throws -> NativeTunnelBinding? {
        let identifier = "com.nssurge.surge-mac.ne"
        let candidates = try processCandidates(name: identifier)
        guard let pid = try trust.trustedPID(candidates: candidates,
                                             validate: { processSignatureValid($0, identifier: identifier) },
                                             recheck: { try processCandidates(name: identifier) }),
              let provider = candidates.first, provider.pid == pid,
              let binding = try NativeTunnelBinding.read(provider: provider, interface: interface),
              try processCandidates(name: identifier) == candidates else { return nil }
        return binding
    }

    /// Queries the kernel IPv4 default route via PF_ROUTE RTM_GET without spawning a subprocess.
    public static func defaultIPv4Interface() throws -> String? {
        guard let result = try RoutingTable.lookupIPv4(destination: "0.0.0.0", netmask: "0.0.0.0"),
              result.isUp, !result.isBlockedRoute else { return nil }
        return result.interface
    }

    public static func vifLockdownStatus() throws -> VIFLockdownStatus {
        try RoutingTable.vifLockdownStatus()
    }

    public static func connectionLossReason(_ status: SCNetworkConnectionStatus) -> String? {
        switch status {
        case .connected: return nil
        case .disconnecting: return "surge_tunnel_disconnecting"
        case .disconnected: return "surge_tunnel_disconnected"
        case .connecting: return "surge_tunnel_connecting"
        default: return "surge_tunnel_status_unknown"
        }
    }

    public static func networkDictionary(_ key: String, read: () -> Any?, error: () -> Int32 = SCError) throws -> [String: Any]? {
        guard let value = read() else {
            let status = error()
            guard status == kSCStatusNoKey else { throw GuardError("Cannot read network state \(key): \(status)") }
            return nil
        }
        guard let dictionary = value as? [String: Any] else { throw GuardError("Invalid network state dictionary: \(key)") }
        return dictionary
    }

    public static func readiness(trustedProcess: Bool? = nil, store: SCDynamicStore? = nil,
                                 addresses currentAddresses: [InterfaceAddress]? = nil,
                                 ownsPublicIPv4: (String) throws -> Bool = { try RoutingTable.publicIPv4Owned(by: $0) }) throws -> Readiness {
        var trust = SurgeProcessTrust()
        return try readiness(trustedProcess: trustedProcess, store: store, addresses: currentAddresses,
                             kernelTrust: &trust, ownsPublicIPv4: ownsPublicIPv4)
    }

    /// Evaluates native readiness checks while reusing caller-owned store, address inventory and kernel trust cache.
    public static func readiness(trustedProcess: Bool? = nil, store: SCDynamicStore? = nil,
                                 addresses currentAddresses: [InterfaceAddress]? = nil,
                                 kernelTrust: inout SurgeProcessTrust,
                                 ownsPublicIPv4: (String) throws -> Bool = { try RoutingTable.publicIPv4Owned(by: $0) }) throws -> Readiness {
        guard let activeStore = store ?? SCDynamicStoreCreate(nil, "surge-guard.probe" as CFString, nil, nil) else {
            throw GuardError("Cannot open SystemConfiguration store")
        }
        func dictionary(_ key: String) throws -> [String: Any]? {
            try networkDictionary(key, read: { SCDynamicStoreCopyValue(activeStore, key as CFString) })
        }
        let primary = try dictionary("State:/Network/Global/IPv4") ?? [:]
        let globalIPv6 = try dictionary("State:/Network/Global/IPv6")
        let service = primary["PrimaryService"] as? String ?? ""
        let interface = primary["PrimaryInterface"] as? String ?? ""
        let ipv6Interface = globalIPv6.map { $0["PrimaryInterface"] as? String ?? "" }
        let serviceConnection = try serviceConnection(service, interface: interface, store: activeStore, kernelTrust: &kernelTrust)
        let connected: Bool
        switch serviceConnection {
        case .configured:
            connected = SCNetworkConnectionCreateWithServiceID(nil, service as CFString, nil, nil)
                .map { SCNetworkConnectionGetStatus($0) == .connected } ?? false
        case .kernel: connected = true // Verified connected kernel-control socket, not a VPN status integer.
        case nil: connected = false
        }
        let interfaceList = try currentAddresses ?? addresses()
        let vifUp = interface.hasPrefix("utun") && interfaceList.contains {
            $0.name == interface && $0.up && $0.address == "198.18.0.1"
        }
        let ownsRoute = try !interface.isEmpty && ownsPublicIPv4(interface)
        return Readiness(trustedProcess: try trustedProcess ?? trustedSurgeRunning(), surgeService: serviceConnection != nil,
                         connected: connected, vifUp: vifUp,
                         ownsDefaultRoute: ownsRoute,
                         ipv6Safe: Policy.ipv6Safe(primaryInterface: ipv6Interface, surgeInterface: interface))
    }
}
