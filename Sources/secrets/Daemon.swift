import Foundation
import LocalAuthentication

func log(_ message: String) {
    let timestamp = ISO8601DateFormatter().string(from: Date())
    FileHandle.standardError.write("[\(timestamp)] \(message)\n".data(using: .utf8)!)
}

/// Namespace names double as Keychain service-name suffixes, so keep them to
/// a conservative charset — no "/", spaces, or anything that would make two
/// different-looking namespaces collide.
func isValidNamespace(_ namespace: String) -> Bool {
    guard !namespace.isEmpty, namespace.count <= 64 else { return false }
    return namespace.allSatisfy { $0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" }
}

/// Key names, tag keys and tag values are stored as Keychain attributes and
/// printed straight back by `list`. A control character in one — ESC above
/// all — would be interpreted by the terminal that prints it (CSI/OSC
/// sequences can rewrite what's on screen, or in some terminals write the
/// clipboard), so they're refused at the boundary.
func hasControlCharacters(_ text: String) -> Bool {
    text.unicodeScalars.contains { $0.value < 0x20 || (0x7F...0x9F).contains($0.value) }
}

/// Descriptions are free text and might legitimately hold a tab; everything
/// else below 0x20, plus DEL and the C1 range, is dropped before a
/// description is echoed to a terminal. A newline in particular would let one
/// entry's description masquerade as another `list` line.
func sanitizedForTerminal(_ text: String) -> String {
    String(String.UnicodeScalarView(text.unicodeScalars.filter {
        $0 == "\t" || !($0.value < 0x20 || (0x7F...0x9F).contains($0.value))
    }))
}

private func invalidName(in request: Request) -> String? {
    if let key = request.key, key.isEmpty || key.count > 256 || hasControlCharacters(key) {
        return "invalid key name (empty, over 256 characters, or contains control characters)"
    }
    for (tagKey, tagValue) in request.tags ?? [:]
    where tagKey.isEmpty || tagValue.isEmpty || hasControlCharacters(tagKey) || hasControlCharacters(tagValue) {
        return "invalid tag (empty, or contains control characters)"
    }
    return nil
}

/// Holds the runtime state that matters: for each authorized process
/// ("session anchor" — a specific Claude Code session, or a specific bare
/// shell), which namespaces it has separately unlocked with Touch ID.
/// Unlocking `movies` never authorizes `bitcashier`, even for the exact same
/// session — each namespace is its own Touch ID grant, since an agent is
/// never meant to be working across both at once.
/// Unlocking one of these also unlocks `ssh` for the same session, so a day's
/// work in that project costs one Touch ID, not one for secrets and another
/// for git/ssh. `secrets unlock ssh` still unlocks ssh on its own.
let namespacesThatAlsoUnlockSSH: Set<String> = ["bitcashier", "movies"]

/// One daemon log line per `get` -- the only op that hands a value out (`secrets
/// get`, and `secrets run` once per key): which value, who asked, how that
/// caller was anchored, and whether it was served. Built from the request and
/// the response's verdict only, never from `response.value`, so no part of a
/// value (nor its length) can reach the log.
enum ValueReadLog {
    static func line(request: Request, caller: Caller, response: Response) -> String {
        let namespace = request.namespace ?? "?"
        let key = request.key ?? "?"
        let name = sanitizedForTerminal("\(namespace)/\(key) \(TaggedSecrets.canonicalLabel(request.tags ?? [:]))")
        let anchor = caller.anchor.map { "pid \($0.pid)" } ?? "none"
        let who = "pid \(caller.pid) (\(caller.path ?? "exited")), anchor \(anchor) via \(caller.decision.source.logName)"
        if response.ok { return "read served: \(name) for \(who)" }
        // Past the unlock check (`locked: false`) the vault itself failed.
        let verdict = response.locked == false ? "failed" : "refused"
        return "read \(verdict): \(name) for \(who): \(sanitizedForTerminal(response.error ?? "unknown"))"
    }
}

/// One Touch ID (or password) prompt: true when approved, else why not.
typealias Authenticator = (_ reason: String, _ namespace: String) -> (Bool, String?)

final class Daemon {
    private var authorizedNamespaces: [SessionAnchor: Set<String>] = [:]
    private let queue = DispatchQueue(label: "dev.pawel.secrets.daemon")
    /// One Touch ID prompt at a time. Without this, any local process could
    /// fire off dozens of `unlock` requests and stack up that many system
    /// dialogs — an easy way to tire a user into approving the wrong one, and
    /// each one pins a handler thread for as long as the prompt stays open.
    private let unlockGate = DispatchSemaphore(value: 1)
    private let store: SecretItemStore
    private let authenticate: Authenticator
    private let identify: (pid_t) -> Caller
    private let writeLog: (String) -> Void

    init(store: SecretItemStore = KeychainStore(),
         authenticate: @escaping Authenticator = Daemon.touchID,
         identify: @escaping (pid_t) -> Caller = ProcessAncestry.sessionCaller,
         log writeLog: @escaping (String) -> Void = { log($0) }) {
        self.store = store
        self.authenticate = authenticate
        self.identify = identify
        self.writeLog = writeLog
    }

    func handle(_ request: Request, peerPID: pid_t) -> Response {
        let caller = identify(peerPID)
        let response = dispatch(request, caller: caller)
        if request.op == "get" {
            writeLog(ValueReadLog.line(request: request, caller: caller, response: response))
        }
        return response
    }

    private func dispatch(_ request: Request, caller: Caller) -> Response {
        let anchor = caller.anchor
        let peerPID = caller.pid

        if let problem = invalidName(in: request) {
            return Response(ok: false, value: nil, keys: nil, locked: nil, error: problem)
        }

        // The ssh namespace holds Secure Enclave key blobs: usable only through
        // the agent, never handed out or overwritten through the generic ops.
        if request.namespace == SSHAgent.namespace, ["get", "set", "undo", "describe"].contains(request.op) {
            return Response(ok: false, value: nil, keys: nil, locked: nil,
                             error: "the ssh namespace is sign-only: use `secrets ssh-keygen` / `secrets ssh-keys`")
        }

        switch request.op {
        case "ssh-keygen":
            guard let label = request.key, isValidKeyLabel(label) else {
                return Response(ok: false, value: nil, keys: nil, locked: nil,
                                 error: "usage: secrets ssh-keygen LABEL  (letters, digits, . _ -; up to 64)")
            }
            return requireUnlocked(anchor, namespace: SSHAgent.namespace) { _ in
                do {
                    let identity = try SSHAgent.generate(label: label)
                    writeLog("ssh-keygen: created Secure Enclave key '\(label)'")
                    return Response(ok: true, value: identity.authorizedKeysLine, keys: nil, locked: false, error: nil)
                } catch {
                    return Response(ok: false, value: nil, keys: nil, locked: false, error: "\(error)")
                }
            }

        case "seal-all":
            // Its own prompt rather than a namespace unlock: it rewrites every
            // namespace, including ones this session never unlocked.
            guard unlockGate.wait(timeout: .now()) == .success else {
                return Response(ok: false, value: nil, keys: nil, locked: nil, error: "another prompt is already open")
            }
            defer { unlockGate.signal() }
            let (approved, why) = authenticate("Encrypt every secrets-vault value with this Mac's Secure Enclave key", "(all)")
            guard approved else { return Response(ok: false, value: nil, keys: nil, locked: nil, error: why ?? "not approved") }
            do {
                var lines: [String] = []
                for namespace in try KeychainStore.allNamespaces() {
                    let result = try KeychainStore.sealPlainValues(namespace: namespace)
                    lines.append("\(namespace): sealed \(result.sealed), already sealed \(result.alreadySealed)")
                }
                writeLog("seal-all: " + lines.joined(separator: "; "))
                return Response(ok: true, value: nil, keys: lines, locked: nil, error: nil)
            } catch {
                return Response(ok: false, value: nil, keys: nil, locked: nil, error: "\(error)")
            }

        case "ssh-keys":
            // Public keys only, so no unlock: they belong in authorized_keys.
            return Response(ok: true, value: nil, keys: SSHAgent.identities().map(\.authorizedKeysLine), locked: nil, error: nil)

        case "unlock":
            guard let namespace = request.namespace, isValidNamespace(namespace) else {
                return Response(ok: false, value: nil, keys: nil, locked: true,
                                 error: "unlock requires a namespace, e.g. `secrets unlock movies`")
            }
            return unlock(anchor: anchor, namespace: namespace)

        case "lock":
            queue.sync {
                guard let anchor else { return }
                if let namespace = request.namespace {
                    authorizedNamespaces[anchor]?.remove(namespace)
                } else {
                    authorizedNamespaces[anchor] = nil
                }
            }
            writeLog("locked \(request.namespace ?? "(all namespaces)")")
            return Response(ok: true, value: nil, keys: nil, locked: true, error: nil)

        case "lock-all":
            // Deliberately available to ANY local caller, not just the
            // sessions being locked: locking only ever removes access, so the
            // worst a stranger can do with it is force a fresh Touch ID. That
            // makes it a safe panic switch when something looks wrong and the
            // user isn't sitting in the session that holds the unlock.
            queue.sync { authorizedNamespaces.removeAll() }
            writeLog("lock-all: cleared every session's unlocks (requested by pid \(peerPID))")
            return Response(ok: true, value: nil, keys: nil, locked: true, error: nil)

        case "status":
            let unlocked = queue.sync { liveNamespaces(for: anchor) }
            if let namespace = request.namespace {
                return Response(ok: true, value: nil, keys: nil, locked: !unlocked.contains(namespace), error: nil)
            }
            return Response(ok: true, value: nil, keys: unlocked.sorted(), locked: unlocked.isEmpty, error: nil)

        case "get":
            return requireUnlocked(anchor, namespace: request.namespace) { namespace in
                do {
                    let value = try TaggedSecrets.get(namespace: namespace, key: request.key ?? "", tags: request.tags ?? [:], store: store)
                    return Response(ok: true, value: value, keys: nil, locked: false, error: nil)
                } catch {
                    return Response(ok: false, value: nil, keys: nil, locked: false, error: "\(error)")
                }
            }

        case "set":
            return requireUnlocked(anchor, namespace: request.namespace) { namespace in
                do {
                    let tags = request.tags ?? [:]
                    try TaggedSecrets.set(namespace: namespace, key: request.key ?? "", tags: tags, value: request.value ?? "", store: store)
                    writeLog("set \(namespace)/\(request.key ?? "?") \(TaggedSecrets.canonicalLabel(tags))")
                    return Response(ok: true, value: nil, keys: nil, locked: false, error: nil)
                } catch {
                    return Response(ok: false, value: nil, keys: nil, locked: false, error: "\(error)")
                }
            }

        case "undo":
            return requireUnlocked(anchor, namespace: request.namespace) { namespace in
                do {
                    try TaggedSecrets.undo(namespace: namespace, key: request.key ?? "", store: store)
                    writeLog("undo \(namespace)/\(request.key ?? "?")")
                    return Response(ok: true, value: nil, keys: nil, locked: false, error: nil)
                } catch {
                    return Response(ok: false, value: nil, keys: nil, locked: false, error: "\(error)")
                }
            }

        case "delete":
            return requireUnlocked(anchor, namespace: request.namespace) { namespace in
                do {
                    let tags = request.tags ?? [:]
                    try TaggedSecrets.delete(namespace: namespace, key: request.key ?? "", tags: tags, store: store)
                    writeLog("deleted \(namespace)/\(request.key ?? "?") \(TaggedSecrets.canonicalLabel(tags))")
                    return Response(ok: true, value: nil, keys: nil, locked: false, error: nil)
                } catch {
                    return Response(ok: false, value: nil, keys: nil, locked: false, error: "\(error)")
                }
            }

        case "list":
            return requireUnlocked(anchor, namespace: request.namespace) { namespace in
                do {
                    if let key = request.key {
                        var lines: [String] = []
                        if let description = TaggedSecrets.getDescription(namespace: namespace, key: key, store: store) {
                            lines.append("description: \(sanitizedForTerminal(description))")
                            // Backfill the comment attribute for keys described
                            // before descriptions lived there, so the whole-
                            // namespace `list` can show it without decrypting.
                            try? store.setComment(namespace: namespace, key: key, comment: description)
                        }
                        lines += try TaggedSecrets.listVariants(namespace: namespace, key: key, store: store)
                        return Response(ok: true, value: nil, keys: lines, locked: false, error: nil)
                    }
                    // Attributes only — never decrypts, so never prompts. Keys
                    // described before 2026-09-23 show no description here
                    // until `list NAMESPACE KEY` or `describe` backfills it.
                    let lines = try KeychainStore.listWithComments(namespace: namespace).map { entry -> String in
                        if let description = entry.comment {
                            return "\(entry.key) — \(sanitizedForTerminal(description))"
                        }
                        return entry.key
                    }
                    return Response(ok: true, value: nil, keys: lines, locked: false, error: nil)
                } catch {
                    return Response(ok: false, value: nil, keys: nil, locked: false, error: "\(error)")
                }
            }

        case "doctor":
            // Opens values but returns only key names and what is wrong.
            return requireUnlocked(anchor, namespace: request.namespace) { namespace in
                let report = TaggedSecrets.doctor(namespace: namespace, keys: request.key.map { [$0] }, store: store)
                let broken = report.filter { $0.problem != nil }.map(\.key)
                writeLog("doctor \(namespace): \(report.count) checked, broken: \(broken.isEmpty ? "none" : broken.joined(separator: ", "))")
                return Response(ok: true, value: nil, keys: report.map(\.line), locked: false, error: nil, broken: broken)
            }

        case "describe":
            return requireUnlocked(anchor, namespace: request.namespace) { namespace in
                do {
                    try TaggedSecrets.setDescription(namespace: namespace, key: request.key ?? "", description: request.value ?? "", store: store)
                    writeLog("described \(namespace)/\(request.key ?? "?")")
                    return Response(ok: true, value: nil, keys: nil, locked: false, error: nil)
                } catch {
                    return Response(ok: false, value: nil, keys: nil, locked: false, error: "\(error)")
                }
            }

        default:
            return Response(ok: false, value: nil, keys: nil, locked: nil, error: "unknown op \(request.op)")
        }
    }

    /// Must be called on `queue`. Drops the anchor's whole entry if its pinned
    /// process has died (or been reused by something else), rather than
    /// silently leaking permission to a lucky new process at the same pid.
    private func liveNamespaces(for anchor: SessionAnchor?) -> Set<String> {
        guard let anchor, let namespaces = authorizedNamespaces[anchor] else { return [] }
        guard ProcessAncestry.isAnchorStillValid(anchor) else {
            authorizedNamespaces[anchor] = nil
            return []
        }
        return namespaces
    }

    private func requireUnlocked(_ anchor: SessionAnchor?, namespace: String?, _ body: (String) -> Response) -> Response {
        guard let namespace, isValidNamespace(namespace) else {
            return Response(ok: false, value: nil, keys: nil, locked: true, error: "missing or invalid namespace")
        }
        let isUnlocked = queue.sync { liveNamespaces(for: anchor).contains(namespace) }
        guard isUnlocked else {
            return Response(ok: false, value: nil, keys: nil, locked: true,
                             error: "locked — run `secrets unlock \(namespace)`")
        }
        return body(namespace)
    }

    private func unlock(anchor: SessionAnchor?, namespace: String) -> Response {
        guard let anchor else {
            return Response(ok: false, value: nil, keys: nil, locked: true, error: "could not identify caller process")
        }

        guard unlockGate.wait(timeout: .now()) == .success else {
            return Response(ok: false, value: nil, keys: nil, locked: true,
                             error: "another unlock prompt is already open — answer or dismiss it first")
        }
        defer { unlockGate.signal() }

        let displayPath = anchor.path.replacingOccurrences(of: NSHomeDirectory(), with: "~")
        let alsoSSH = namespacesThatAlsoUnlockSSH.contains(namespace)
        let what = alsoSSH ? "'\(namespace)' and SSH" : "'\(namespace)'"
        let (success, failureReason) = authenticate("Unlock \(what) for \(displayPath) (pid \(anchor.pid))", namespace)
        if success {
            let granted: Set<String> = alsoSSH ? [namespace, SSHAgent.namespace] : [namespace]
            queue.sync { authorizedNamespaces[anchor, default: []].formUnion(granted) }
            writeLog("unlocked \(granted.sorted().joined(separator: "+")) for pid \(anchor.pid) (\(anchor.path))")
            return Response(ok: true, value: nil, keys: nil, locked: false, error: nil)
        } else {
            writeLog("unlock of '\(namespace)' failed: \(failureReason ?? "unknown")")
            return Response(ok: false, value: nil, keys: nil, locked: true, error: failureReason ?? "authentication failed")
        }
    }

    /// For the ssh agent: true when `anchor` already holds `namespace`, else
    /// one Touch ID prompt and true on success. Unlike `unlock`, a caller that
    /// finds a prompt already open WAITS for it instead of failing: a ProxyJump
    /// starts two ssh processes in the same session that both need a
    /// signature, and the second should ride on the first one's answer.
    func ensureUnlocked(anchor: SessionAnchor?, namespace: String, purpose: String) -> Bool {
        guard let anchor else { return false }
        if queue.sync(execute: { liveNamespaces(for: anchor).contains(namespace) }) { return true }
        guard unlockGate.wait(timeout: .now() + 175) == .success else { return false }
        defer { unlockGate.signal() }
        if queue.sync(execute: { liveNamespaces(for: anchor).contains(namespace) }) { return true }

        let displayPath = anchor.path.replacingOccurrences(of: NSHomeDirectory(), with: "~")
        let (success, failureReason) = authenticate(
            "Use \(purpose). Unlocks SSH for \(displayPath) (pid \(anchor.pid)) until it exits", namespace)
        guard success else {
            writeLog("ssh unlock failed: \(failureReason ?? "unknown")")
            return false
        }
        queue.sync { _ = authorizedNamespaces[anchor, default: []].insert(namespace) }
        writeLog("unlocked namespace '\(namespace)' for pid \(anchor.pid) (\(anchor.path)) via ssh-agent")
        return true
    }

    /// The production `Authenticator`: one Touch ID (or password) prompt.
    /// Callers hold `unlockGate`.
    static func touchID(reason: String, namespace: String) -> (Bool, String?) {
        let context = LAContext()
        var policy: LAPolicy = .deviceOwnerAuthenticationWithBiometrics
        var evalError: NSError?
        if !context.canEvaluatePolicy(policy, error: &evalError) {
            policy = .deviceOwnerAuthentication
            guard context.canEvaluatePolicy(policy, error: &evalError) else {
                return (false, "authentication unavailable: \(evalError?.localizedDescription ?? "unknown")")
            }
        }

        // The prompt is the user's only chance to notice a request they didn't
        // make: any local process can ask for an unlock and hope the user
        // approves it reflexively. Callers name the exact requesting
        // executable and pid (and for ssh, the command) so an unexpected one
        // stands out; a bare basename like "zsh" wouldn't.
        let semaphore = DispatchSemaphore(value: 0)
        var success = false
        var failureReason: String?
        context.evaluatePolicy(policy, localizedReason: reason) { result, error in
            success = result
            failureReason = error?.localizedDescription
            semaphore.signal()
        }
        // LocalAuthentication has its own timeout, but nothing here should
        // rest on it: a prompt that somehow never resolves would otherwise
        // hold the unlock gate — and every future unlock — until a restart.
        // Kept under the client's 180s response timeout so the client always
        // hears the daemon's verdict rather than giving up first and leaving
        // an unlock to land after it has already reported failure.
        if semaphore.wait(timeout: .now() + 170) == .timedOut {
            context.invalidate()
            log("unlock of '\(namespace)' abandoned: prompt unanswered")
            return (false, "Touch ID prompt timed out")
        }

        return (success, failureReason)
    }
}

/// SSH key labels end up in authorized_keys comments and Keychain key names.
func isValidKeyLabel(_ label: String) -> Bool {
    guard !label.isEmpty, label.count <= 64 else { return false }
    return label.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" || $0 == ".") }
}
