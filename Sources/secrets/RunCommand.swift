import Darwin
import Foundation

/// `secrets run NAMESPACE [ENV[=KEY] ...] -- command args...`
///
/// Replaces "source .env.local, then run the tool": the named keys (or, with none named, every
/// untagged key in the namespace) are fetched through the daemon and handed to the command as
/// environment variables, then this process EXECS the command -- nothing is written to disk, and
/// the values exist only in that command's environment. `ENV=KEY` renames on the way in, for
/// tools that want a different name than the vault uses (HCLOUD_TOKEN=HETZNER_API_TOKEN).
///
/// The caller the daemon sees is this CLI, so the parent-process rule that trips scripts calling
/// `secrets get` from a subshell does not apply; a locked namespace is unlocked here first, with
/// one Touch ID prompt.
func runWithSecrets(_ args: [String]) -> Never {
    func fail(_ message: String) -> Never {
        FileHandle.standardError.write("secrets run: \(message)\n".data(using: .utf8)!)
        exit(64)
    }
    guard let separator = args.firstIndex(of: "--"), separator >= 1, separator + 1 < args.count else {
        fail("usage: secrets run NAMESPACE [ENV[=KEY] ...] -- command [args...]")
    }
    let namespace = args[0]
    guard namespace != SSHAgent.namespace else { fail("the ssh namespace is sign-only") }
    let selections = Array(args[1..<separator])
    let command = Array(args[(separator + 1)...])

    func request(_ op: String, key: String? = nil) -> Response {
        do {
            return try sendRequest(Request(op: op, namespace: namespace, key: key, value: nil, tags: nil), socketPath: socketPath)
        } catch {
            fail("\(error)")
        }
    }

    if request("status").locked ?? true {
        let unlocked = request("unlock")
        guard unlocked.ok else { fail(unlocked.error ?? "unlock failed") }
    }

    // (environment name, vault key)
    var pairs: [(String, String)] = []
    if selections.isEmpty {
        let listed = request("list")
        guard listed.ok else { fail(listed.error ?? "list failed") }
        // `list` lines are "KEY" or "KEY — description"
        pairs = (listed.keys ?? []).compactMap { line in
            line.components(separatedBy: " — ").first.map { ($0, $0) }
        }
    } else {
        for selection in selections {
            let parts = selection.split(separator: "=", maxSplits: 1).map(String.init)
            pairs.append(parts.count == 2 ? (parts[0], parts[1]) : (parts[0], parts[0]))
        }
    }

    for (envName, key) in pairs {
        guard !envName.isEmpty, envName.allSatisfy({ $0.isLetter || $0.isNumber || $0 == "_" }) else {
            fail("'\(envName)' is not a valid environment variable name")
        }
        let got = request("get", key: key)
        if got.ok, let value = got.value {
            setenv(envName, value, 1)
        } else if selections.isEmpty {
            // whole-namespace mode: a tagged-only key has no single value to export
            FileHandle.standardError.write("secrets run: skipped \(key) (\(got.error ?? "no value"))\n".data(using: .utf8)!)
        } else {
            fail("\(key): \(got.error ?? "no value")")
        }
    }

    var argv: [UnsafeMutablePointer<CChar>?] = command.map { strdup($0) }
    argv.append(nil)
    execvp(command[0], &argv)
    fail("could not run \(command[0]): \(String(cString: strerror(errno)))")
}
