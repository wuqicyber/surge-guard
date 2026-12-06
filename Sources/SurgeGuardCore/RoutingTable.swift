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

public struct VIFLockdownStatus: Codable, Equatable {
    public enum State: String, Codable, Equatable {
        case absent, partial, active
    }

    public let state: State
    public let ipv4Lower: Bool
    public let ipv4Upper: Bool
    public let ipv6Lower: Bool
    public let ipv6Upper: Bool

    public var anyInstalled: Bool { state != .absent }
    public var fullyActive: Bool { state == .active }

    public init(ipv4Lower: Bool, ipv4Upper: Bool, ipv6Lower: Bool, ipv6Upper: Bool) {
        self.ipv4Lower = ipv4Lower
        self.ipv4Upper = ipv4Upper
        self.ipv6Lower = ipv6Lower
        self.ipv6Upper = ipv6Upper
        let activeCount = [ipv4Lower, ipv4Upper, ipv6Lower, ipv6Upper].filter { $0 }.count
        self.state = activeCount == 4 ? .active : activeCount == 0 ? .absent : .partial
    }
}

public enum RoutingTable {
    // One host per IPv4 quadrant detects /1 or /2 hijacks that leave 0.0.0.0/0 pointing at Surge.
    public static let publicIPv4Probes = ["32.0.0.1", "64.0.0.1", "128.0.0.1", "192.0.2.1"]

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

    public static func isGuardRoute(_ result: RouteLookupResult?) -> Bool {
        guard let result else { return false }
        return result.isUp && result.isReject && result.interface == "lo0" && result.maskPrefixLength == 1
    }

    public static func vifLockdownStatus(
        ipv4Lookup: (String, String?) throws -> RouteLookupResult? = { try lookupIPv4(destination: $0, netmask: $1) },
        ipv6Lookup: (String, Int?) throws -> RouteLookupResult? = { try lookupIPv6(destination: $0, prefixLength: $1) }
    ) throws -> VIFLockdownStatus {
        let ipv4Lower = isGuardRoute(try ipv4Lookup("0.0.0.0", "128.0.0.0"))
        let ipv4Upper = isGuardRoute(try ipv4Lookup("128.0.0.0", "128.0.0.0"))
        let ipv6Lower = isGuardRoute(try ipv6Lookup("::", 1))
        let ipv6Upper = isGuardRoute(try ipv6Lookup("8000::", 1))
        return VIFLockdownStatus(ipv4Lower: ipv4Lower, ipv4Upper: ipv4Upper,
                                 ipv6Lower: ipv6Lower, ipv6Upper: ipv6Upper)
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
