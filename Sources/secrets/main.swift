import Foundation

let socketDir = NSString(string: "~/Library/Application Support/secrets").expandingTildeInPath
// Overridable so a second daemon can run beside the LaunchAgent's -- used to
// migrate between builds and to test one before installing it. Keep it short:
// a Unix socket path is capped at 104 bytes.
let socketPath = ProcessInfo.processInfo.environment["SECRETS_SOCKET_PATH"] ?? socketDir + "/secrets.sock"
// Point ssh here: `IdentityAgent ~/Library/Application Support/secrets/ssh-agent.sock` in ~/.ssh/config.
let sshAgentSocketPath = ProcessInfo.processInfo.environment["SECRETS_SSH_AGENT_SOCKET_PATH"] ?? socketDir + "/ssh-agent.sock"

func printUsage() {
    print("""
    usage: secrets <command> <namespace> [args] [tag=value ...]

    Namespaces scope both the Keychain storage and the Touch ID grant —
    unlocking "movies" never authorizes "bitcashier", even in the same
    session. Pick one namespace per app/project (e.g. "movies", "bitcashier").

    Within a namespace, a KEY can hold multiple TAGGED VARIANTS of the same
    secret — e.g. one MONGODB_URI per environment/app. Trailing tag=value
    pairs on get/set/delete select or create a variant; omit them for the
    plain untagged value (fully backward compatible with keys that never use
    tags).

    commands:
      unlock NAMESPACE                 authorize this session for NAMESPACE with Touch ID
      lock [NAMESPACE]                 end authorization for NAMESPACE, or all namespaces if omitted
      lock-all                         panic switch: clear EVERY session's unlocks, from anywhere
      status [NAMESPACE]               show unlocked namespaces, or whether one is unlocked
      get NAMESPACE KEY [tag=value...] print the secret value for KEY (untagged, or the matching tagged variant)
      set NAMESPACE KEY [tag=value...] store KEY (unlocking NAMESPACE first, Touch ID): at a terminal, offers the clipboard's text first (Enter takes it),
                                   else asks for the value (hidden, Enter ends it); otherwise reads stdin to EOF
                                   (refuses empty input)
      set NAMESPACE KEY --from-clipboard [--clear-clipboard] [tag=value...]
                                       store KEY from the clipboard (works without a terminal, e.g. Claude Code's `!`)
      doctor NAMESPACE [KEY]           open every value (or KEY's) and name the broken ones, never printing values
      describe NAMESPACE KEY           set/update KEY's description, reading it from stdin
      undo NAMESPACE KEY               restore the value the last `set` overwrote (one level)
      delete NAMESPACE KEY [tag=value...]  remove KEY (untagged, or one tagged variant)
      list NAMESPACE                   list stored key names in NAMESPACE, with descriptions (not values)
      list NAMESPACE KEY                list KEY's description + stored tag variants (not values)
      ssh-keygen LABEL                 create a Secure Enclave SSH key (needs `secrets unlock ssh`); prints its public key
      run NAMESPACE [ENV[=KEY]...] -- CMD   run CMD with vault keys as env vars (all untagged keys if none named)
      seal-all                         encrypt every stored value with this Mac's Secure Enclave key (one Touch ID)
      ssh-keys                         print the public keys the ssh agent serves (authorized_keys lines)
      daemon                            run the background daemon (used by the LaunchAgent — don't call directly)

    examples:
      secrets set movies MONGODB_URI environment=production app=web <<< "mongodb://prod-web..."
      secrets set movies MONGODB_URI environment=production app=worker <<< "mongodb://prod-worker..."
      secrets describe movies MONGODB_URI <<< "Primary app database connection string"
      secrets get movies MONGODB_URI environment=production app=web
      secrets list movies MONGODB_URI
    """)
}

func readStdin() -> String {
    var input = ""
    while let line = Swift.readLine(strippingNewline: false) {
        input += line
    }
    if input.hasSuffix("\n") { input.removeLast() }
    return input
}

func parseTags(_ args: [String]) -> [String: String]? {
    var tags: [String: String] = [:]
    for arg in args {
        guard let eq = arg.firstIndex(of: "=") else { return nil }
        let key = String(arg[arg.startIndex..<eq])
        let value = String(arg[arg.index(after: eq)...])
        guard !key.isEmpty, !value.isEmpty else { return nil }
        tags[key] = value
    }
    return tags
}

func fail(_ message: String) -> Never {
    FileHandle.standardError.write("error: \(message)\n".data(using: .utf8)!)
    exit(1)
}

/// Exits non-zero on any failure, so a caller that runs on (the clipboard
/// clear) only does so after an ok. For `set`, the daemon answers ok only
/// once the stored value has been opened again and matched.
func runClient(_ request: Request) {
    do {
        let response = try sendRequest(request, socketPath: socketPath)
        if !response.ok {
            fail(response.error ?? "unknown")
        }
        switch request.op {
        case "get", "ssh-keygen":
            print(response.value ?? "")
        case "ssh-keys", "seal-all":
            for line in response.keys ?? [] { print(line) }
        case "list":
            for key in response.keys ?? [] { print(key) }
        case "doctor":
            for line in response.keys ?? [] { print(line) }
            let broken = response.broken ?? []
            if !broken.isEmpty { fail("\(broken.count) broken: \(broken.joined(separator: ", ")) -- set each again") }
        case "status":
            if request.namespace != nil {
                print((response.locked ?? true) ? "locked" : "unlocked")
            } else {
                let unlocked = response.keys ?? []
                print(unlocked.isEmpty ? "locked (no namespaces unlocked)" : "unlocked: " + unlocked.joined(separator: ", "))
            }
        default:
            print("ok")
        }
    } catch {
        fail("\(error)")
    }
}

let arguments = CommandLine.arguments
guard arguments.count > 1 else {
    printUsage()
    exit(1)
}

switch arguments[1] {
case "daemon":
    try FileManager.default.createDirectory(
        atPath: socketDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    chmod(socketDir, 0o700)
    let daemon = Daemon()
    let agent = SSHAgent(socketPath: sshAgentSocketPath, daemon: daemon)
    Thread.detachNewThread {
        do { try agent.run() } catch { log("ssh-agent failed to start: \(error)") }
    }
    let server = SocketServer(socketPath: socketPath, daemon: daemon)
    try server.run()

case "unlock":
    guard arguments.count > 2 else { print("usage: secrets unlock NAMESPACE"); exit(1) }
    runClient(Request(op: "unlock", namespace: arguments[2], key: nil, value: nil, tags: nil))

case "lock":
    let namespace = arguments.count > 2 ? arguments[2] : nil
    runClient(Request(op: "lock", namespace: namespace, key: nil, value: nil, tags: nil))

case "lock-all":
    runClient(Request(op: "lock-all", namespace: nil, key: nil, value: nil, tags: nil))

case "status":
    let namespace = arguments.count > 2 ? arguments[2] : nil
    runClient(Request(op: "status", namespace: namespace, key: nil, value: nil, tags: nil))

case "get":
    guard arguments.count > 3 else { print("usage: secrets get NAMESPACE KEY [tag=value ...]"); exit(1) }
    guard let tags = parseTags(Array(arguments[4...])) else { print("bad tag argument, expected key=value"); exit(1) }
    runClient(Request(op: "get", namespace: arguments[2], key: arguments[3], value: nil, tags: tags))

case "set":
    guard arguments.count > 3 else {
        print("usage: secrets set NAMESPACE KEY [--from-clipboard [--clear-clipboard]] [tag=value ...]   (value read from stdin)")
        exit(1)
    }
    var rest = Array(arguments[4...])
    let fromClipboard = rest.contains("--from-clipboard")
    let clearClipboard = rest.contains("--clear-clipboard")
    rest.removeAll { $0 == "--from-clipboard" || $0 == "--clear-clipboard" }
    guard !clearClipboard || fromClipboard else { fail("--clear-clipboard goes with --from-clipboard") }
    guard let tags = parseTags(rest) else { print("bad tag argument, expected key=value"); exit(1) }
    do {
        // Before any question: a person is asked for Touch ID first, not told after answering.
        if let refused = try unlockIfLocked(arguments[2], send: { try sendRequest($0, socketPath: socketPath) }) {
            fail(refused)
        }
        if fromClipboard {
            let clipboard = try SecretInput.readClipboard()
            runClient(Request(op: "set", namespace: arguments[2], key: arguments[3], value: clipboard.value, tags: tags))
            if clearClipboard, !SecretInput.clearClipboard(ifUnchangedSince: clipboard.changeCount) {
                FileHandle.standardError.write("note: the clipboard changed since it was read; left it alone\n".data(using: .utf8)!)
            }
        } else if isatty(0) != 0, let clipboard = try? SecretInput.readClipboard(),
            try SecretInput.askTakesClipboard(length: clipboard.value.count)
        {
            runClient(Request(op: "set", namespace: arguments[2], key: arguments[3], value: clipboard.value, tags: tags))
        } else {
            runClient(Request(op: "set", namespace: arguments[2], key: arguments[3], value: try SecretInput.fromStandardInput(), tags: tags))
        }
    } catch {
        fail("\(error)")
    }

case "doctor":
    guard arguments.count > 2 else { print("usage: secrets doctor NAMESPACE [KEY]"); exit(1) }
    runClient(Request(op: "doctor", namespace: arguments[2], key: arguments.count > 3 ? arguments[3] : nil, value: nil, tags: nil))

case "describe":
    guard arguments.count > 3 else { print("usage: secrets describe NAMESPACE KEY   (description read from stdin)"); exit(1) }
    runClient(Request(op: "describe", namespace: arguments[2], key: arguments[3], value: readStdin(), tags: nil))

case "undo":
    guard arguments.count > 3 else { print("usage: secrets undo NAMESPACE KEY"); exit(1) }
    runClient(Request(op: "undo", namespace: arguments[2], key: arguments[3], value: nil, tags: nil))

case "delete":
    guard arguments.count > 3 else { print("usage: secrets delete NAMESPACE KEY [tag=value ...]"); exit(1) }
    guard let tags = parseTags(Array(arguments[4...])) else { print("bad tag argument, expected key=value"); exit(1) }
    runClient(Request(op: "delete", namespace: arguments[2], key: arguments[3], value: nil, tags: tags))

case "ssh-keygen":
    guard arguments.count > 2 else { print("usage: secrets ssh-keygen LABEL"); exit(1) }
    runClient(Request(op: "ssh-keygen", namespace: "ssh", key: arguments[2], value: nil, tags: nil))

case "run":
    runWithSecrets(Array(arguments.dropFirst(2)))

case "seal-all":
    runClient(Request(op: "seal-all", namespace: nil, key: nil, value: nil, tags: nil))

case "ssh-keys":
    runClient(Request(op: "ssh-keys", namespace: nil, key: nil, value: nil, tags: nil))

case "list":
    guard arguments.count > 2 else { print("usage: secrets list NAMESPACE [KEY]"); exit(1) }
    let key = arguments.count > 3 ? arguments[3] : nil
    runClient(Request(op: "list", namespace: arguments[2], key: key, value: nil, tags: nil))

default:
    printUsage()
    exit(1)
}
