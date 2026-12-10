import Foundation
import Network
import NetworkExtension

// MARK: - Rust core (FFI)
//
// The symbols below are the C API of core/engine (see
// core/engine/src/ffi.rs and core/bindings/swift/AdGuardianCore.h).
// They are declared with @_silgen_name so no bridging header is needed.
// The compiled Rust library must be linked into this target first:
// run scripts/build-ios-core.sh on macOS and add the resulting
// AdGuardianCore.xcframework to the AdGuardianNetworkExtension target.
// Until that is done the extension will not link — this is expected,
// not a code error. See docs/development.md.

@_silgen_name("adguardian_engine_new")
private func rustEngineNew() -> UnsafeMutableRawPointer?

@_silgen_name("adguardian_engine_free")
private func rustEngineFree(_ engine: UnsafeMutableRawPointer?)

@_silgen_name("adguardian_engine_load_rules_text")
private func rustEngineLoadRulesText(
    _ engine: UnsafeMutableRawPointer?,
    _ text: UnsafePointer<CChar>?
) -> Int

@_silgen_name("adguardian_engine_add_allowlist")
private func rustEngineAddAllowlist(
    _ engine: UnsafeMutableRawPointer?,
    _ domain: UnsafePointer<CChar>?
) -> Int32

@_silgen_name("adguardian_dns_decide")
private func rustDNSDecide(
    _ engine: UnsafeMutableRawPointer?,
    _ packet: UnsafePointer<UInt8>?,
    _ packetLength: Int,
    _ out: UnsafeMutablePointer<UInt8>?,
    _ outCapacity: Int
) -> Int

/// AdGuardian packet tunnel.
///
/// This is a DNS-only tunnel: the tunnel's DNS settings point the
/// system resolver at the tunnel address (10.8.0.1), so only DNS
/// queries arrive here as IPv4/UDP packets to port 53. Every query is
/// decided by the Rust core (`adguardian_dns_decide`):
/// * Blocked — answer locally with 0.0.0.0 / :: (built by the core),
///   wrapped in an IP/UDP packet back to the client.
/// * Forward — send the query to 1.1.1.1:53 over UDP and wrap the
///   answer back to the client.
/// * Drop — malformed packet, discarded, never forwarded.
/// Non-DNS packets are not expected in a DNS-only tunnel and are
/// dropped.
///
/// Status: implemented, but NOT built or tested — there is no macOS /
/// Xcode in this environment. The first real test must be on a Mac
/// with a real iPhone (Network Extensions do not run in the Simulator).
final class PacketTunnelProvider: NEPacketTunnelProvider {

    // Tunnel addresses. The system resolver is pointed at the tunnel
    // DNS address via NEDNSSettings; the tunnel interface itself uses
    // the local address.
    private static let tunnelDNSAddress = "10.8.0.1"
    private static let tunnelLocalAddress = "10.8.0.2"
    private static let upstreamDNS = "1.1.1.1"
    private static let upstreamPort: UInt16 = 53

    private var engine: UnsafeMutableRawPointer?
    private var packetID: UInt16 = 0
    private let queue = DispatchQueue(label: "com.mohamadjaafri.adguardian.tunnel")
    /// Serial queue guarding `pending`: NWConnection callbacks run on
    /// `queue`, so `pending` must never be touched with `queue.sync`
    /// from inside those callbacks (that would deadlock).
    private let pendingQueue = DispatchQueue(label: "com.mohamadjaafri.adguardian.pending")
    /// Pending forwarded queries, keyed by (DNS transaction ID, client port).
    private var pending: [UInt32: PendingQuery] = [:]
    private var stats = TunnelStats()

    private struct PendingQuery {
        let clientAddress: [UInt8]  // 4 bytes, IPv4
        let clientPort: UInt16
    }

    // MARK: - Lifecycle

    override func startTunnel(options: [String: NSObject]?,
                              completionHandler: @escaping (Error?) -> Void) {
        let engine = rustEngineNew()
        guard let engine else {
            completionHandler(NSError(
                domain: "AdGuardian", code: 1,
                userInfo: [NSLocalizedDescriptionKey: "Could not create the Rust filter engine."]
            ))
            return
        }
        self.engine = engine
        do {
            try loadRules(into: engine)
        } catch {
            rustEngineFree(engine)
            self.engine = nil
            // Fail closed: without rules the tunnel must not start.
            completionHandler(error)
            return
        }

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: Self.tunnelDNSAddress)
        settings.ipv4Settings = NEIPv4Settings(
            addresses: [Self.tunnelLocalAddress],
            subnetMasks: ["255.255.255.255"]
        )
        let dnsSettings = NEDNSSettings(servers: [Self.tunnelDNSAddress])
        dnsSettings.matchDomains = [""]  // all domains go through this tunnel
        settings.dnsSettings = dnsSettings

        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self else { return }
            if let error {
                // Fail closed: without tunnel settings there is no filtering.
                NSLog("AdGuardian: failed to set tunnel settings: \(error)")
                if let engine = self.engine {
                    rustEngineFree(engine)
                    self.engine = nil
                }
                completionHandler(error)
                return
            }
            self.readPackets()
            completionHandler(nil)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason,
                            completionHandler: @escaping () -> Void) {
        pendingQueue.sync { pending.removeAll() }
        queue.sync {
            if let engine {
                rustEngineFree(engine)
                self.engine = nil
            }
        }
        completionHandler()
    }

    // MARK: - Rules

    /// Load the bundled blocklist and allowlist into the Rust engine.
    /// Fails (and therefore refuses to start) if the blocklist is
    /// missing — fail closed rather than pretend to protect.
    private func loadRules(into engine: UnsafeMutableRawPointer) throws {
        guard let blocklistURL = Bundle.main.url(forResource: "blocklist", withExtension: "txt"),
              let blocklist = try? String(contentsOf: blocklistURL, encoding: .utf8) else {
            throw NSError(
                domain: "AdGuardian", code: 2,
                userInfo: [NSLocalizedDescriptionKey: "Blocklist (blocklist.txt) not found in the extension bundle."]
            )
        }
        _ = blocklist.withCString { rustEngineLoadRulesText(engine, $0) }
        if let allowlistURL = Bundle.main.url(forResource: "allowlist", withExtension: "txt"),
           let allowlist = try? String(contentsOf: allowlistURL, encoding: .utf8) {
            for line in allowlist.components(separatedBy: .newlines) {
                let domain = line.trimmingCharacters(in: .whitespaces)
                guard !domain.isEmpty, !domain.hasPrefix("#") else { continue }
                _ = domain.withCString { rustEngineAddAllowlist(engine, $0) }
            }
        }
    }

    // MARK: - Packet loop

    private func readPackets() {
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self else { return }
            for (packet, _) in zip(packets, protocols) {
                self.handlePacket(packet)
            }
            self.readPackets()
        }
    }

    private func handlePacket(_ packet: Data) {
        guard let engine else { return }
        guard let parsed = parseIPv4UDPPacket(packet) else { return }
        // DNS-only tunnel: only UDP packets to the tunnel DNS address,
        // port 53, are handled. Everything else is dropped.
        guard parsed.destinationPort == Self.upstreamPort,
              parsed.destinationAddressBytes == Self.tunnelDNSAddressBytes else { return }

        let dnsQuery = parsed.payload
        var out = [UInt8](repeating: 0, count: 4096)
        let outCapacity = out.count
        let result = dnsQuery.withUnsafeBytes { queryPtr in
            out.withUnsafeMutableBytes { outPtr in
                rustDNSDecide(
                    engine,
                    queryPtr.baseAddress?.assumingMemoryBound(to: UInt8.self),
                    dnsQuery.count,
                    outPtr.baseAddress?.assumingMemoryBound(to: UInt8.self),
                    outCapacity
                )
            }
        }
        switch result {
        case let n where n > 0:
            stats.blocked += 1
            let response = Data(out.prefix(n))
            writeDNSResponse(response, to: parsed)
        case 0:
            stats.forwarded += 1
            forwardQuery(dnsQuery, from: parsed)
        default:
            // -1 Drop (malformed) or -2 response too large: discard.
            stats.dropped += 1
        }
    }

    // MARK: - Forwarding

    private func forwardQuery(_ dnsQuery: Data, from parsed: ParsedPacket) {
        guard dnsQuery.count >= 2 else { return }
        let transactionID = UInt16(dnsQuery[0]) << 8 | UInt16(dnsQuery[1])
        let key = UInt32(transactionID) << 16 | UInt32(parsed.sourcePort)
        pendingQueue.sync {
            pending[key] = PendingQuery(
                clientAddress: parsed.sourceAddressBytes, clientPort: parsed.sourcePort
            )
        }
        let connection = NWConnection(
            host: NWEndpoint.Host(Self.upstreamDNS),
            port: NWEndpoint.Port(rawValue: Self.upstreamPort)!,
            using: .udp
        )
        connection.stateUpdateHandler = { [weak self] state in
            if case .failed = state {
                _ = self?.pendingQueue.sync { self?.pending.removeValue(forKey: key) }
                connection.cancel()
            }
        }
        connection.start(queue: queue)
        connection.send(content: dnsQuery, completion: .contentProcessed { [weak self] error in
            if error != nil {
                _ = self?.pendingQueue.sync { self?.pending.removeValue(forKey: key) }
                connection.cancel()
            }
        })
        connection.receiveMessage { [weak self] content, _, _, error in
            guard let self else { return }
            defer { connection.cancel() }
            guard error == nil, let content, !content.isEmpty else {
                _ = self.pendingQueue.sync { self.pending.removeValue(forKey: key) }
                return
            }
            let pendingQuery: PendingQuery? = self.pendingQueue.sync {
                self.pending.removeValue(forKey: key)
            }
            guard let pendingQuery else { return }
            self.writeDNSResponse(content, to: pendingQuery)
        }
        // Give up on unanswered queries after 5 seconds.
        queue.asyncAfter(deadline: .now() + 5) { [weak self] in
            guard let self else { return }
            let existed = self.pendingQueue.sync { self.pending.removeValue(forKey: key) != nil }
            if existed { connection.cancel() }
        }
    }

    // MARK: - Writing responses

    private func writeDNSResponse(_ dnsResponse: Data, to parsed: ParsedPacket) {
        let packet = buildIPPacket(
            sourceAddress: parsed.destinationAddressBytes,
            destinationAddress: parsed.sourceAddressBytes,
            sourcePort: parsed.destinationPort,
            destinationPort: parsed.sourcePort,
            payload: dnsResponse
        )
        _ = packetFlow.writePackets([packet], withProtocols: [NSNumber(value: AF_INET)])
    }

    private func writeDNSResponse(_ dnsResponse: Data, to pending: PendingQuery) {
        let packet = buildIPPacket(
            sourceAddress: Self.tunnelDNSAddressBytes,
            destinationAddress: pending.clientAddress,
            sourcePort: Self.upstreamPort,
            destinationPort: pending.clientPort,
            payload: dnsResponse
        )
        _ = packetFlow.writePackets([packet], withProtocols: [NSNumber(value: AF_INET)])
    }

    // MARK: - IPv4 / UDP parsing and building

    private struct ParsedPacket {
        let sourceAddressBytes: [UInt8]
        let destinationAddressBytes: [UInt8]
        let sourceAddress: String
        let destinationAddress: String
        let sourcePort: UInt16
        let destinationPort: UInt16
        let payload: Data  // DNS payload
    }

    private static let tunnelDNSAddressBytes: [UInt8] = [10, 8, 0, 1]

    private var tunnelDNSAddressBytes: [UInt8] { Self.tunnelDNSAddressBytes }

    private func parseIPv4UDPPacket(_ packet: Data) -> ParsedPacket? {
        guard packet.count >= 28 else { return nil }  // 20 IPv4 + 8 UDP
        let bytes = [UInt8](packet)
        guard bytes[0] >> 4 == 4 else { return nil }  // IPv4 only
        let headerLength = Int(bytes[0] & 0x0F) * 4
        guard headerLength >= 20, packet.count >= headerLength + 8 else { return nil }
        guard bytes[9] == 17 else { return nil }  // UDP only
        let totalLength = Int(bytes[2]) << 8 | Int(bytes[3])
        guard totalLength >= headerLength + 8, totalLength <= packet.count else { return nil }
        let sourceAddressBytes = Array(bytes[12..<16])
        let destinationAddressBytes = Array(bytes[16..<20])
        let udpStart = headerLength
        let sourcePort = UInt16(bytes[udpStart]) << 8 | UInt16(bytes[udpStart + 1])
        let destinationPort = UInt16(bytes[udpStart + 2]) << 8 | UInt16(bytes[udpStart + 3])
        let udpLength = Int(bytes[udpStart + 4]) << 8 | Int(bytes[udpStart + 5])
        guard udpLength >= 8, headerLength + udpLength <= packet.count else { return nil }
        let payload = packet.subdata(in: (udpStart + 8)..<(headerLength + udpLength))
        return ParsedPacket(
            sourceAddressBytes: sourceAddressBytes,
            destinationAddressBytes: destinationAddressBytes,
            sourceAddress: sourceAddressBytes.map(String.init).joined(separator: "."),
            destinationAddress: destinationAddressBytes.map(String.init).joined(separator: "."),
            sourcePort: sourcePort,
            destinationPort: destinationPort,
            payload: payload
        )
    }

    /// Build an IPv4/UDP packet. The UDP checksum is 0, which is
    /// allowed (optional) for IPv4. The IPv4 header checksum is computed.
    private func buildIPPacket(sourceAddress: [UInt8], destinationAddress: [UInt8],
                               sourcePort: UInt16, destinationPort: UInt16,
                               payload: Data) -> Data {
        packetID &+= 1
        let totalLength = 20 + 8 + payload.count
        var header = [UInt8](repeating: 0, count: 20)
        header[0] = 0x45  // IPv4, 20-byte header
        header[2] = UInt8(totalLength >> 8)
        header[3] = UInt8(totalLength & 0xFF)
        header[4] = UInt8(packetID >> 8)
        header[5] = UInt8(packetID & 0xFF)
        header[6] = 0x40  // Don't fragment
        header[8] = 64    // TTL
        header[9] = 17    // UDP
        header[10] = 0; header[11] = 0  // checksum, filled below
        header[12...15] = sourceAddress[0...3]
        header[16...19] = destinationAddress[0...3]
        let checksum = ipv4Checksum(header)
        header[10] = UInt8(checksum >> 8)
        header[11] = UInt8(checksum & 0xFF)

        var udp = [UInt8](repeating: 0, count: 8)
        udp[0] = UInt8(sourcePort >> 8); udp[1] = UInt8(sourcePort & 0xFF)
        udp[2] = UInt8(destinationPort >> 8); udp[3] = UInt8(destinationPort & 0xFF)
        let udpLength = 8 + payload.count
        udp[4] = UInt8(udpLength >> 8); udp[5] = UInt8(udpLength & 0xFF)
        // udp[6...7] = 0: UDP checksum optional for IPv4.

        var packet = Data(header)
        packet.append(contentsOf: udp)
        packet.append(payload)
        return packet
    }

    private func ipv4Checksum(_ header: [UInt8]) -> UInt16 {
        var sum: UInt32 = 0
        for i in stride(from: 0, to: header.count, by: 2) {
            sum += UInt32(header[i]) << 8 | UInt32(header[i + 1])
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16)
        }
        return ~UInt16(sum & 0xFFFF)
    }
}

// MARK: - Statistics (App Group shared defaults)

/// Counters shared with the app through the App Group. The group
/// `group.com.mohamadjaafri.adguardian` must exist in the Apple
/// Developer account and be enabled in both targets; until then the
/// counts fall back to the extension's own defaults and the app sees 0.
private struct TunnelStats {
    private static let suiteName = "group.com.mohamadjaafri.adguardian"
    private static let dateKey = "adguardian_stats_date"
    private static let blockedKey = "adguardian_blocked"
    private static let forwardedKey = "adguardian_forwarded"
    private static let droppedKey = "adguardian_dropped"

    private var defaults: UserDefaults {
        UserDefaults(suiteName: Self.suiteName) ?? .standard
    }

    var blocked: Int {
        get { value(forKey: Self.blockedKey) }
        set { setValue(newValue, forKey: Self.blockedKey) }
    }
    var forwarded: Int {
        get { value(forKey: Self.forwardedKey) }
        set { setValue(newValue, forKey: Self.forwardedKey) }
    }
    var dropped: Int {
        get { value(forKey: Self.droppedKey) }
        set { setValue(newValue, forKey: Self.droppedKey) }
    }

    private func value(forKey key: String) -> Int {
        resetIfNewDay()
        return defaults.integer(forKey: key)
    }

    private func setValue(_ value: Int, forKey key: String) {
        resetIfNewDay()
        defaults.set(value, forKey: key)
    }

    /// Counters are per day; a new day resets them to 0.
    private func resetIfNewDay() {
        let today = ISO8601DateFormatter().string(from: Date()).prefix(10)
        if defaults.string(forKey: Self.dateKey) != String(today) {
            defaults.set(String(today), forKey: Self.dateKey)
            defaults.set(0, forKey: Self.blockedKey)
            defaults.set(0, forKey: Self.forwardedKey)
            defaults.set(0, forKey: Self.droppedKey)
        }
    }
}
