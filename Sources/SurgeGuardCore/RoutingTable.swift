import Foundation
import Darwin

public struct RouteLookupResult: Equatable {
    public let interface: String
    public let flags: Int32
    public let maskPrefixLength: Int?

    public var isUp: Bool { flags & RTF_UP != 0 }
    public var isReject: Bool { flags & RTF_REJECT != 0 }
    public var isBlackhole: Bool { flags & RTF_BLACKHOLE != 0 }
    public var isBlockedRoute: Bool { isReject || isBlackhole }

    public init(interface: String, flags: Int32, maskPrefixLength: Int? = nil) {
        self.interface = interface
        self.flags = flags
        self.maskPrefixLength = maskPrefixLength
    }
}

public struct IPv4GuardRouteSpec: Equatable {
    public let destination: String
    public let netmask: String
    public let prefixLength: Int

    public var cidr: String { "\(destination)/\(prefixLength)" }

    public init(destination: String, netmask: String, prefixLength: Int) {
        self.destination = destination
        self.netmask = netmask
        self.prefixLength = prefixLength
    }
}

public struct VIFLockdownStatus: Codable, Equatable {
    public enum State: String, Codable, Equatable {
        case absent, partial, active
    }

    public let state: State
    public let ipv4Lower: Bool
    public let ipv4Upper: Bool
    public let ipv6Lower: Bool
    public let ipv6Upper: Bool
    public let ipv4Matched: Int?
    public let ipv4Expected: Int?
    public let ipv6Matched: Int?
    public let ipv6Expected: Int?

    public var anyInstalled: Bool { state != .absent }
    public var fullyActive: Bool { state == .active }
    public var ipv4Count: Int { ipv4Matched ?? ((ipv4Lower ? 1 : 0) + (ipv4Upper ? 1 : 0)) }
    public var ipv4Total: Int { ipv4Expected ?? 2 }
    public var ipv6Count: Int { ipv6Matched ?? ((ipv6Lower ? 1 : 0) + (ipv6Upper ? 1 : 0)) }
    public var ipv6Total: Int { ipv6Expected ?? 2 }
    public var ipv6Active: Bool { ipv6Lower && ipv6Upper }

    public var menuSummary: String {
        if state == .active {
            return ipv6Active
                ? "IPv4 \(ipv4Count)/\(ipv4Total) + IPv6 \(ipv6Count)/\(ipv6Total)"
                : "IPv4 \(ipv4Count)/\(ipv4Total)，未启用 IPv6 锁定"
        }
        return "IPv4 \(ipv4Count)/\(ipv4Total)，IPv6 \(ipv6Count)/\(ipv6Total)"
    }

    public var diagnosticSummary: String {
        "IPv4 \(ipv4Count)/\(ipv4Total) (lower=\(ipv4Lower), upper=\(ipv4Upper)), IPv6 \(ipv6Count)/\(ipv6Total) (::/1=\(ipv6Lower), 8000::/1=\(ipv6Upper))"
    }

    public init(ipv4SplitLowerMatched: Int, ipv4LegacyLower: Bool, ipv4Upper: Bool, ipv6Lower: Bool, ipv6Upper: Bool) {
        let splitTotal = RoutingTable.ipv4SplitLowerGuardSpecs.count
        let splitCount = min(max(ipv4SplitLowerMatched, 0), splitTotal)
        let ipv4LowerComplete = splitCount == splitTotal || ipv4LegacyLower
        let ipv4LowerAny = splitCount > 0 || ipv4LegacyLower
        let useLegacyIPv4 = ipv4LegacyLower && splitCount < splitTotal
        self.ipv4Lower = ipv4LowerComplete
        self.ipv4Upper = ipv4Upper
        self.ipv6Lower = ipv6Lower
        self.ipv6Upper = ipv6Upper
        self.ipv4Matched = (useLegacyIPv4 ? 1 : splitCount) + (ipv4Upper ? 1 : 0)
        self.ipv4Expected = useLegacyIPv4 ? 2 : splitTotal + 1
        self.ipv6Matched = (ipv6Lower ? 1 : 0) + (ipv6Upper ? 1 : 0)
        self.ipv6Expected = RoutingTable.ipv6GuardDestinations.count
        let ipv4Complete = ipv4LowerComplete && ipv4Upper
        let ipv4Any = ipv4LowerAny || ipv4Upper
        let ipv6Complete = ipv6Lower && ipv6Upper
        let ipv6Any = ipv6Lower || ipv6Upper
        self.state = !ipv4Any && !ipv6Any ? .absent : (ipv4Complete && (ipv6Complete || !ipv6Any) ? .active : .partial)
    }

    public init(ipv4Lower: Bool, ipv4Upper: Bool, ipv6Lower: Bool, ipv6Upper: Bool) {
        self.init(ipv4SplitLowerMatched: 0, ipv4LegacyLower: ipv4Lower, ipv4Upper: ipv4Upper,
                  ipv6Lower: ipv6Lower, ipv6Upper: ipv6Upper)
    }
}

public enum RoutingTable {
    // One host per IPv4 quadrant detects /1 or /2 hijacks that leave 0.0.0.0/0 pointing at Surge.
    public static let publicIPv4Probes = ["32.0.0.1", "64.0.0.1", "128.0.0.1", "192.0.2.1"]
    // Surge 6.13.0 splits 0.0.0.0/1 into 1.0.0.0/8..64.0.0.0/2 so 0.0.0.0/8 stays uncovered by reject routes.
    public static let ipv4SplitLowerGuardSpecs = [
        IPv4GuardRouteSpec(destination: "1.0.0.0", netmask: "255.0.0.0", prefixLength: 8),
        IPv4GuardRouteSpec(destination: "2.0.0.0", netmask: "254.0.0.0", prefixLength: 7),
        IPv4GuardRouteSpec(destination: "4.0.0.0", netmask: "252.0.0.0", prefixLength: 6),
        IPv4GuardRouteSpec(destination: "8.0.0.0", netmask: "248.0.0.0", prefixLength: 5),
        IPv4GuardRouteSpec(destination: "16.0.0.0", netmask: "240.0.0.0", prefixLength: 4),
        IPv4GuardRouteSpec(destination: "32.0.0.0", netmask: "224.0.0.0", prefixLength: 3),
        IPv4GuardRouteSpec(destination: "64.0.0.0", netmask: "192.0.0.0", prefixLength: 2)
    ]
    public static let ipv4LegacyLowerGuardSpec = IPv4GuardRouteSpec(destination: "0.0.0.0", netmask: "128.0.0.0", prefixLength: 1)
    public static let ipv4UpperGuardSpec = IPv4GuardRouteSpec(destination: "128.0.0.0", netmask: "128.0.0.0", prefixLength: 1)
    public static let ipv6GuardDestinations = ["::", "8000::"]

    private static let sequenceLock = NSLock()
    private static var nextSequence: Int32 = 1

    private static func allocateSequence() -> Int32 {
        sequenceLock.lock()
        defer { sequenceLock.unlock() }
        let current = nextSequence
        nextSequence = current == Int32.max ? 1 : current + 1
        return current
    }

    private static func roundup(_ length: Int) -> Int {
        length > 0 ? ((length + 3) & ~3) : 4
    }

    public static func contiguousPrefixLength(_ bytes: [UInt8]) -> Int? {
        var prefix = 0
        var seenZero = false
        for byte in bytes {
            for shift in stride(from: 7, through: 0, by: -1) {
                if (byte & (1 << shift)) != 0 {
                    if seenZero { return nil }
                    prefix += 1
                } else {
                    seenZero = true
                }
            }
        }
        return prefix
    }

    public static func lookupIPv4(destination: String, netmask: String? = nil) throws -> RouteLookupResult? {
        guard !destination.utf8.contains(0) else { throw GuardError("Invalid IPv4 route destination") }
        var dst = sockaddr_in()
        dst.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        dst.sin_family = sa_family_t(AF_INET)
        guard inet_pton(AF_INET, destination, &dst.sin_addr) == 1 else {
            throw GuardError("Invalid IPv4 route destination: \(destination)")
        }
        var mask: sockaddr_in?
        if let netmask {
            guard !netmask.utf8.contains(0) else { throw GuardError("Invalid IPv4 route netmask") }
            var parsed = sockaddr_in()
            parsed.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            parsed.sin_family = sa_family_t(AF_INET)
            guard inet_pton(AF_INET, netmask, &parsed.sin_addr) == 1 else {
                throw GuardError("Invalid IPv4 route netmask: \(netmask)")
            }
            mask = parsed
        }
        let dstBytes = withUnsafeBytes(of: &dst) { Array($0) }
        let maskBytes = mask.map { value -> [UInt8] in
            var copy = value
            return withUnsafeBytes(of: &copy) { Array($0) }
        }
        return try lookup(family: AF_INET, destinationSockaddr: dstBytes, netmaskSockaddr: maskBytes)
    }

    public static func lookupIPv6(destination: String, prefixLength: Int? = nil) throws -> RouteLookupResult? {
        guard !destination.utf8.contains(0) else { throw GuardError("Invalid IPv6 route destination") }
        var dst = sockaddr_in6()
        dst.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        dst.sin6_family = sa_family_t(AF_INET6)
        guard inet_pton(AF_INET6, destination, &dst.sin6_addr) == 1 else {
            throw GuardError("Invalid IPv6 route destination: \(destination)")
        }
        var mask: sockaddr_in6?
        if let prefixLength {
            guard (0...128).contains(prefixLength) else {
                throw GuardError("Invalid IPv6 prefix length: \(prefixLength)")
            }
            var parsed = sockaddr_in6()
            parsed.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            parsed.sin6_family = sa_family_t(AF_INET6)
            var bytes = [UInt8](repeating: 0, count: 16)
            let fullBytes = prefixLength / 8
            let remainingBits = prefixLength % 8
            for index in 0..<fullBytes { bytes[index] = 0xff }
            if remainingBits > 0 { bytes[fullBytes] = UInt8((0xff << (8 - remainingBits)) & 0xff) }
            withUnsafeMutableBytes(of: &parsed.sin6_addr) { raw in
                raw.copyBytes(from: bytes)
            }
            mask = parsed
        }
        let dstBytes = withUnsafeBytes(of: &dst) { Array($0) }
        let maskBytes = mask.map { value -> [UInt8] in
            var copy = value
            return withUnsafeBytes(of: &copy) { Array($0) }
        }
        return try lookup(family: AF_INET6, destinationSockaddr: dstBytes, netmaskSockaddr: maskBytes)
    }

    private static func lookup(family: Int32, destinationSockaddr: [UInt8], netmaskSockaddr: [UInt8]?) throws -> RouteLookupResult? {
        let fd = socket(PF_ROUTE, SOCK_RAW, AF_UNSPEC)
        guard fd >= 0 else { throw GuardError("Cannot open routing socket: errno \(errno)") }
        defer { close(fd) }
        let flags = fcntl(fd, F_GETFL)
        guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else {
            throw GuardError("Cannot configure routing socket")
        }

        let headerSize = MemoryLayout<rt_msghdr>.size
        let dstAligned = roundup(destinationSockaddr.count)
        let maskAligned = netmaskSockaddr.map { roundup($0.count) } ?? 0
        let totalSize = headerSize + dstAligned + maskAligned

        var header = rt_msghdr()
        header.rtm_msglen = UInt16(totalSize)
        header.rtm_version = UInt8(RTM_VERSION)
        header.rtm_type = UInt8(RTM_GET)
        header.rtm_addrs = RTA_DST | (netmaskSockaddr != nil ? RTA_NETMASK : 0)
        let pid = getpid()
        let seq = allocateSequence()
        header.rtm_pid = pid
        header.rtm_seq = seq

        var message = [UInt8](repeating: 0, count: totalSize)
        message.withUnsafeMutableBytes { raw in
            raw.storeBytes(of: header, as: rt_msghdr.self)
            for (index, byte) in destinationSockaddr.enumerated() {
                raw[headerSize + index] = byte
            }
            if let netmaskSockaddr {
                for (index, byte) in netmaskSockaddr.enumerated() {
                    raw[headerSize + dstAligned + index] = byte
                }
            }
        }

        var sent = -1
        repeat {
            sent = message.withUnsafeBytes { Darwin.write(fd, $0.baseAddress!, totalSize) }
        } while sent < 0 && errno == EINTR
        if sent < 0 {
            if errno == ESRCH { return nil }
            throw GuardError("Cannot query routing table: errno \(errno)")
        }
        guard sent == totalSize else { throw GuardError("Incomplete routing socket request") }

        var buffer = [UInt8](repeating: 0, count: 4096)
        let deadline = SystemClock.seconds + 0.5
        while true {
            let now = SystemClock.seconds
            guard now < deadline else { throw GuardError("Routing table query timed out") }
            let remainingMs = Int32(max(1, ceil((deadline - now) * 1000)))
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let ready = poll(&pfd, 1, remainingMs)
            if ready < 0 {
                if errno == EINTR { continue }
                throw GuardError("Cannot wait for routing reply: errno \(errno)")
            }
            guard ready > 0 else { throw GuardError("Routing table query timed out") }
            let count = Darwin.read(fd, &buffer, buffer.count)
            if count < 0 {
                if errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK { continue }
                throw GuardError("Cannot read routing reply: errno \(errno)")
            }
            guard count >= headerSize else { continue }
            let reply = buffer.withUnsafeBytes { $0.load(as: rt_msghdr.self) }
            guard reply.rtm_version == UInt8(RTM_VERSION), reply.rtm_type == UInt8(RTM_GET),
                  reply.rtm_pid == pid, reply.rtm_seq == seq else { continue }
            if reply.rtm_errno == ESRCH { return nil }
            guard reply.rtm_errno == 0 else {
                throw GuardError("Routing table lookup failed: errno \(reply.rtm_errno)")
            }
            guard reply.rtm_index > 0 else { return nil }
            var name = [CChar](repeating: 0, count: Int(IF_NAMESIZE))
            guard if_indextoname(UInt32(reply.rtm_index), &name) != nil else { return nil }
            let replyLength = min(count, Int(reply.rtm_msglen))
            let maskPrefixLength = parseNetmaskPrefixLength(buffer: buffer, replyLength: replyLength,
                                                            headerSize: headerSize, addrs: reply.rtm_addrs,
                                                            family: family)
            return RouteLookupResult(interface: String(cString: name), flags: Int32(reply.rtm_flags),
                                     maskPrefixLength: maskPrefixLength)
        }
    }

    private static func parseNetmaskPrefixLength(buffer: [UInt8], replyLength: Int, headerSize: Int,
                                                 addrs: Int32, family: Int32) -> Int? {
        guard addrs & RTA_NETMASK != 0 else { return nil }
        var offset = headerSize
        for bit in [RTA_DST, RTA_GATEWAY, RTA_NETMASK] {
            guard addrs & bit != 0 else { continue }
            guard offset < replyLength else { return nil }
            let saLen = Int(buffer[offset])
            let step = roundup(saLen)
            if bit == RTA_NETMASK {
                let addrOffset: Int
                let addrLength: Int
                if family == AF_INET {
                    addrOffset = MemoryLayout<sockaddr_in>.offset(of: \.sin_addr)!
                    addrLength = 4
                } else {
                    addrOffset = MemoryLayout<sockaddr_in6>.offset(of: \.sin6_addr)!
                    addrLength = 16
                }
                // Darwin trims trailing zero bytes from radix-tree netmask sockaddrs (and may emit sa_len == 0 for /0).
                var maskBytes = [UInt8](repeating: 0, count: addrLength)
                let available = min(saLen, replyLength - offset)
                if available > addrOffset {
                    let copyCount = min(addrLength, available - addrOffset)
                    for index in 0..<copyCount {
                        maskBytes[index] = buffer[offset + addrOffset + index]
                    }
                }
                return contiguousPrefixLength(maskBytes)
            }
            guard offset + step <= replyLength else { return nil }
            offset += step
        }
        return nil
    }

    public static func isGuardRoute(_ result: RouteLookupResult?, expectedPrefixLength: Int = 1) -> Bool {
        guard let result else { return false }
        return result.isUp && result.isReject && result.interface == "lo0" && result.maskPrefixLength == expectedPrefixLength
    }

    public static func vifLockdownStatus(
        ipv4Lookup: (String, String?) throws -> RouteLookupResult? = { try lookupIPv4(destination: $0, netmask: $1) },
        ipv6Lookup: (String, Int?) throws -> RouteLookupResult? = { try lookupIPv6(destination: $0, prefixLength: $1) }
    ) throws -> VIFLockdownStatus {
        var splitLowerMatched = 0
        for spec in ipv4SplitLowerGuardSpecs {
            if isGuardRoute(try ipv4Lookup(spec.destination, spec.netmask), expectedPrefixLength: spec.prefixLength) {
                splitLowerMatched += 1
            }
        }
        let ipv4LegacyLower = isGuardRoute(try ipv4Lookup(ipv4LegacyLowerGuardSpec.destination, ipv4LegacyLowerGuardSpec.netmask),
                                           expectedPrefixLength: ipv4LegacyLowerGuardSpec.prefixLength)
        let ipv4Upper = isGuardRoute(try ipv4Lookup(ipv4UpperGuardSpec.destination, ipv4UpperGuardSpec.netmask),
                                     expectedPrefixLength: ipv4UpperGuardSpec.prefixLength)
        let ipv6Lower = isGuardRoute(try ipv6Lookup(ipv6GuardDestinations[0], 1), expectedPrefixLength: 1)
        let ipv6Upper = isGuardRoute(try ipv6Lookup(ipv6GuardDestinations[1], 1), expectedPrefixLength: 1)
        return VIFLockdownStatus(ipv4SplitLowerMatched: splitLowerMatched, ipv4LegacyLower: ipv4LegacyLower,
                                 ipv4Upper: ipv4Upper, ipv6Lower: ipv6Lower, ipv6Upper: ipv6Upper)
    }

    public static func publicIPv4Owned(
        by interface: String,
        lookup: (String) throws -> RouteLookupResult? = { try lookupIPv4(destination: $0) }
    ) throws -> Bool {
        guard !interface.isEmpty else { return false }
        for probe in publicIPv4Probes {
            guard let result = try lookup(probe),
                  result.isUp, !result.isBlockedRoute, result.interface == interface else {
                return false
            }
        }
        return true
    }
}
