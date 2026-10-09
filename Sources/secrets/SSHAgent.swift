import CryptoKit
import Darwin
import Foundation

/// An ssh-agent (draft-miller-ssh-agent) whose keys live in the Secure Enclave
/// and whose use is gated by the same session-pinned Touch ID unlock as every
/// other namespace, under the namespace `ssh`.
///
/// Why the Secure Enclave and not a key file stored as a secret: an agent
/// holding a plain private key has to load it into memory, where anything
/// running as the user can copy it for good -- the exposure the 2026-09-27
/// theft was about. A Secure Enclave key cannot be exported at all; what the
/// vault stores is its `dataRepresentation`, a blob wrapped by THIS Mac's
/// enclave and useless anywhere else. The keys are created WITHOUT a biometric
/// access control (that would prompt on every signature, which is Secretive's
/// behaviour and the reason this exists); the daemon's unlock is the gate.
///
/// What an unlock covers: the Claude Code session that asked, or -- outside
/// Claude -- the terminal tab's outermost shell, so every ssh/git started from
/// that tab shares one Touch ID (`ProcessAncestry.terminalSessionAnchor`).
final class SSHAgent {
    static let namespace = "ssh"
    static let keyPrefix = "SSH_KEY_"
    private static let keyType = "ecdsa-sha2-nistp256"

    private let socketPath: String
    private let daemon: Daemon
    private let connectionSlots = DispatchSemaphore(value: 32)
    /// An agent message is a key blob plus up to a few KB of session data;
    /// nothing legitimate comes near this.
    private static let maxMessageBytes = 256 * 1024
    /// ssh may hold the connection while the user answers Touch ID, so the
    /// idle limit is generous; it only reaps clients that went silent.
    private static let ioTimeoutSeconds = 300

    // draft-miller-ssh-agent message numbers
    private static let agentFailure: UInt8 = 5
    private static let requestIdentities: UInt8 = 11
    private static let identitiesAnswer: UInt8 = 12
    private static let signRequest: UInt8 = 13
    private static let signResponse: UInt8 = 14

    init(socketPath: String, daemon: Daemon) {
        self.socketPath = socketPath
        self.daemon = daemon
    }

    // MARK: keys

    struct Identity {
        let label: String
        let key: SecureEnclave.P256.Signing.PrivateKey
        var blob: Data { SSHWire.publicKeyBlob(key.publicKey) }
        var authorizedKeysLine: String { "\(SSHAgent.keyType) \(blob.base64EncodedString()) \(label)" }
    }

    /// Reads every stored key. Loading a blob into the enclave never prompts,
    /// and the public half is not secret, so listing needs no unlock.
    static func identities() -> [Identity] {
        guard let entries = try? KeychainStore.listWithComments(namespace: namespace) else { return [] }
        return entries.compactMap { entry in
            guard entry.key.hasPrefix(keyPrefix),
                  let encoded = try? TaggedSecrets.get(namespace: namespace, key: entry.key, tags: [:]),
                  let blob = Data(base64Encoded: encoded),
                  let key = try? SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob) else { return nil }
            return Identity(label: String(entry.key.dropFirst(keyPrefix.count)), key: key)
        }
    }

    static func generate(label: String) throws -> Identity {
        guard SecureEnclave.isAvailable else { throw SSHAgentError.noSecureEnclave }
        let name = keyPrefix + label
        if (try? TaggedSecrets.get(namespace: namespace, key: name, tags: [:])) != nil {
            throw SSHAgentError.exists(label)
        }
        let key = try SecureEnclave.P256.Signing.PrivateKey()
        try TaggedSecrets.set(namespace: namespace, key: name, tags: [:], value: key.dataRepresentation.base64EncodedString())
        let identity = Identity(label: label, key: key)
        try? TaggedSecrets.setDescription(namespace: namespace, key: name, description: identity.authorizedKeysLine)
        return identity
    }

    // MARK: server

    func run() throws {
        let listenFD = try listenUnixSocket(at: socketPath)
        log("ssh-agent listening on \(socketPath)")
        while true {
            let clientFD = accept(listenFD, nil, nil)
            guard clientFD >= 0 else { usleep(50_000); continue }
            guard connectionSlots.wait(timeout: .now()) == .success else { close(clientFD); continue }
            DispatchQueue.global().async {
                defer { self.connectionSlots.signal() }
                self.serve(clientFD)
            }
        }
    }

    private func serve(_ fd: Int32) {
        defer { close(fd) }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        var timeout = timeval(tv_sec: Self.ioTimeoutSeconds, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        guard let peerPID = ProcessAncestry.peerPID(of: fd) else { return }

        // One connection carries any number of requests; ssh asks for the key
        // list and then a signature over the same socket.
        while let message = readMessage(fd) {
            writeMessage(fd, handle(message, peerPID: peerPID))
        }
    }

    private func handle(_ message: Data, peerPID: pid_t) -> Data {
        guard let type = message.first else { return Data([Self.agentFailure]) }
        var reader = SSHWire.Reader(message.dropFirst())
        switch type {
        case Self.requestIdentities:
            let identities = Self.identities()
            var out = Data([Self.identitiesAnswer])
            out.appendUInt32(UInt32(identities.count))
            for identity in identities {
                out.appendString(identity.blob)
                out.appendString(Data(identity.label.utf8))
            }
            return out

        case Self.signRequest:
            guard let blob = reader.readString(), let payload = reader.readString(), reader.readUInt32() != nil,
                  let identity = Self.identities().first(where: { $0.blob == blob }) else {
                return Data([Self.agentFailure])
            }
            let anchor = ProcessAncestry.terminalSessionAnchor(forPeerPID: peerPID)
            let command = ProcessAncestry.commandLine(of: peerPID) ?? "ssh"
            guard daemon.ensureUnlocked(anchor: anchor, namespace: Self.namespace,
                                        purpose: "SSH key '\(identity.label)' for \(command)") else {
                return Data([Self.agentFailure])
            }
            guard let signature = try? identity.key.signature(for: payload) else { return Data([Self.agentFailure]) }
            log("ssh: signed with '\(identity.label)' for pid \(peerPID) (\(command))")
            var out = Data([Self.signResponse])
            out.appendString(SSHWire.signatureBlob(signature))
            return out

        default:
            // Extensions (session-bind@openssh.com, ...), add/remove identity,
            // lock/unlock: none apply to enclave keys. Failure is the reply
            // the protocol defines for "not supported".
            return Data([Self.agentFailure])
        }
    }

    private func readMessage(_ fd: Int32) -> Data? {
        guard let header = readExactly(fd, 4) else { return nil }
        let length = header.reduce(0) { ($0 << 8) | Int($1) }
        guard length > 0, length <= Self.maxMessageBytes else { return nil }
        return readExactly(fd, length)
    }

    private func readExactly(_ fd: Int32, _ count: Int) -> Data? {
        var buffer = [UInt8](repeating: 0, count: count)
        var offset = 0
        while offset < count {
            let n = buffer.withUnsafeMutableBufferPointer { read(fd, $0.baseAddress! + offset, count - offset) }
            if n <= 0 { return nil }
            offset += n
        }
        return Data(buffer)
    }

    private func writeMessage(_ fd: Int32, _ body: Data) {
        var framed = Data()
        framed.appendUInt32(UInt32(body.count))
        framed.append(body)
        writeFully(fd, [UInt8](framed))
    }
}

enum SSHAgentError: Error, CustomStringConvertible {
    case noSecureEnclave
    case exists(String)

    var description: String {
        switch self {
        case .noSecureEnclave: return "this Mac has no Secure Enclave"
        case .exists(let label): return "an SSH key named '\(label)' already exists"
        }
    }
}

/// RFC 4251 encodings for the two structures the agent emits.
enum SSHWire {
    /// RFC 5656: string "ecdsa-sha2-nistp256", string "nistp256", string Q
    static func publicKeyBlob(_ key: P256.Signing.PublicKey) -> Data {
        var out = Data()
        out.appendString(Data("ecdsa-sha2-nistp256".utf8))
        out.appendString(Data("nistp256".utf8))
        out.appendString(key.x963Representation)
        return out
    }

    /// RFC 5656: string "ecdsa-sha2-nistp256", string (mpint r, mpint s).
    /// CryptoKit signs SHA-256 of the payload, which is what nistp256 specifies.
    static func signatureBlob(_ signature: P256.Signing.ECDSASignature) -> Data {
        let raw = signature.rawRepresentation   // r || s, 32 bytes each
        var inner = Data()
        inner.appendString(mpint(raw.prefix(32)))
        inner.appendString(mpint(raw.suffix(32)))
        var out = Data()
        out.appendString(Data("ecdsa-sha2-nistp256".utf8))
        out.appendString(inner)
        return out
    }

    /// Positive big-endian integer: no leading zero bytes, plus one zero byte
    /// when the top bit is set so it is not read as negative.
    static func mpint(_ bytes: Data) -> Data {
        var trimmed = Data(bytes.drop(while: { $0 == 0 }))
        if let first = trimmed.first, first & 0x80 != 0 { trimmed.insert(0, at: 0) }
        return trimmed
    }

    struct Reader {
        private var data: Data
        init(_ data: Data) { self.data = Data(data) }

        mutating func readUInt32() -> UInt32? {
            guard data.count >= 4 else { return nil }
            let value = data.prefix(4).reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
            data = Data(data.dropFirst(4))
            return value
        }

        mutating func readString() -> Data? {
            guard let length = readUInt32(), data.count >= Int(length) else { return nil }
            let value = Data(data.prefix(Int(length)))
            data = Data(data.dropFirst(Int(length)))
            return value
        }
    }
}

extension Data {
    mutating func appendUInt32(_ value: UInt32) {
        append(contentsOf: [UInt8(value >> 24 & 0xFF), UInt8(value >> 16 & 0xFF), UInt8(value >> 8 & 0xFF), UInt8(value & 0xFF)])
    }

    mutating func appendString(_ bytes: Data) {
        appendUInt32(UInt32(bytes.count))
        append(bytes)
    }
}
