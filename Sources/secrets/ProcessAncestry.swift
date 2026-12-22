import Darwin
import Foundation

/// Identifies the process that should be trusted for a given socket connection,
/// so the daemon can pin an unlock to one specific Claude Code session (or one
/// bare terminal shell) instead of trusting every process the Mac user owns.
///
/// `startTime` is what makes the pin hold up against pid reuse: pids are
/// recycled, and a later process — including another `claude` at the very same
/// executable path, e.g. the next session the user opens — could otherwise land
/// on a pid that a dead session had unlocked. A (pid, path, start time) triple
/// names one specific process instance, not just a pid.
struct SessionAnchor: Hashable {
    let pid: pid_t
    let path: String
    let startTime: UInt64
}

/// What the kernel says about one process, as the anchor decision needs it.
struct ProcessFacts: Equatable {
    let pid: pid_t
    let parentPID: pid_t
    let uid: uid_t
    let path: String
    let startSeconds: UInt64
    let startMicroseconds: UInt64

    var anchor: SessionAnchor { SessionAnchor(pid: pid, path: path, startTime: startSeconds) }

    func startedBefore(_ other: ProcessFacts) -> Bool {
        (startSeconds, startMicroseconds) < (other.startSeconds, other.startMicroseconds)
    }
}

/// One walk up a caller's parent chain.
struct AncestryWalk: Equatable {
    /// The caller itself, as read at the start of the walk.
    var caller: ProcessFacts?
    var claudeAncestor: SessionAnchor?
    var immediateParent: SessionAnchor?
    var outermostShell: SessionAnchor?
    /// The topmost process on the chain, the one whose parent is launchd: the
    /// root of a detached tree (the caller itself if launchd is its parent).
    /// Set exactly when the walk ended at launchd.
    var detachedRoot: ProcessFacts?
    var endedAtLaunchd: Bool { detachedRoot != nil }
}

enum AnchorSource: Equatable {
    case claudeAncestor
    case environmentClaudePID
    case environmentRejected(String)
    case fallback
}

extension AnchorSource {
    /// How the anchor was reached, as the daemon log names it: a Claude Code
    /// ancestor, a detached caller's accepted `CLAUDE_PID`, or the caller's
    /// own parent chain (no Claude session; its unlock is that parent's own
    /// Touch ID prompt).
    var logName: String {
        switch self {
        case .claudeAncestor: return "ancestry"
        case .environmentClaudePID: return "CLAUDE_PID"
        case .environmentRejected, .fallback: return "parent"
        }
    }
}

struct AnchorDecision: Equatable {
    let anchor: SessionAnchor?
    let source: AnchorSource
}

/// The process on the other end of a socket request, as read once at the
/// start of the request, and the anchor it was given.
struct Caller: Equatable {
    let pid: pid_t
    /// The caller's executable; nil when it could not be read (it exited).
    let path: String?
    let decision: AnchorDecision
    var anchor: SessionAnchor? { decision.anchor }
}

enum ProcessAncestry {
    /// The macOS peer-credentials sockopt for AF_UNIX sockets: gives the pid of
    /// whatever process is on the other end of an accepted connection.
    static func peerPID(of socketFD: Int32) -> pid_t? {
        var pid: pid_t = 0
        var len = socklen_t(MemoryLayout<pid_t>.size)
        let result = getsockopt(socketFD, SOL_LOCAL, LOCAL_PEERPID, &pid, &len)
        return result == 0 ? pid : nil
    }

    // PROC_PIDPATHINFO_MAXSIZE (4 * MAXPATHLEN) — the macro itself is marked
    // unavailable to Swift on this SDK, so the value is inlined here.
    private static let maxPathInfoSize = 4 * 1024

    static func executablePath(of pid: pid_t) -> String? {
        var buffer = [Int8](repeating: 0, count: maxPathInfoSize)
        let length = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        guard length > 0 else { return nil }
        return String(cString: buffer)
    }

    private static func bsdInfo(of pid: pid_t) -> proc_bsdinfo? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        let result = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size)
        return result == size ? info : nil
    }

    /// Whole seconds since the epoch at which the process started, as the
    /// kernel records it — stable for the life of the process, different for
    /// any later process that reuses its pid.
    static func startTime(of pid: pid_t) -> UInt64? {
        bsdInfo(of: pid).map { $0.pbi_start_tvsec }
    }

    /// The kernel's view of one live process, read in one place so the anchor
    /// decision below can be a pure function over injected facts.
    static func liveFacts(of pid: pid_t) -> ProcessFacts? {
        guard let info = bsdInfo(of: pid), let path = executablePath(of: pid) else { return nil }
        return ProcessFacts(pid: pid, parentPID: pid_t(bitPattern: info.pbi_ppid), uid: info.pbi_uid, path: path,
                            startSeconds: info.pbi_start_tvsec, startMicroseconds: info.pbi_start_tvusec)
    }

    /// Claude Code's actual running binary is a versioned file under
    /// `.../claude/versions/<version>` (its kernel "comm" name is just the
    /// version string, e.g. "2.1.278") — the "claude" you invoke is a
    /// launcher shim, not the process itself. So match either a literal
    /// `claude` executable name, or that versions-directory shape.
    static func looksLikeClaudeCode(_ path: String) -> Bool {
        if (path as NSString).lastPathComponent == "claude" { return true }
        let components = path.split(separator: "/")
        guard components.count >= 3 else { return false }
        return components[components.count - 2] == "versions"
            && components[components.count - 3] == "claude"
    }

    private static let shells: Set<String> = ["zsh", "bash", "sh", "fish", "dash", "ksh", "tcsh"]

    /// Walks up the caller's parent chain once, recording the first Claude
    /// Code ancestor, the immediate parent, the outermost shell below that
    /// Claude ancestor (or below launchd), and whether the chain ended at
    /// launchd (pid 1) rather than at an unreadable process or the depth cap.
    /// Each process on the chain is read once, the caller included.
    static func walk(fromPeerPID peerPID: pid_t, maxDepth: Int = 24,
                     facts: (pid_t) -> ProcessFacts?) -> AncestryWalk {
        var result = AncestryWalk(caller: facts(peerPID))
        guard var current = result.caller else { return result }
        for _ in 0..<maxDepth {
            let parent = current.parentPID
            if parent == 1 {
                result.detachedRoot = current
                return result
            }
            guard parent > 1, let candidate = facts(parent) else { return result }
            if result.immediateParent == nil { result.immediateParent = candidate.anchor }
            if looksLikeClaudeCode(candidate.path) {
                result.claudeAncestor = candidate.anchor
                return result
            }
            if shells.contains((candidate.path as NSString).lastPathComponent) { result.outermostShell = candidate.anchor }
            current = candidate
        }
        return result
    }

    /// The anchor for a request, given its walk. A Claude Code ancestor always
    /// wins. When the walk ended at launchd without one -- a process detached
    /// from its Claude Code session (`cmd &` from a shell that then exited) --
    /// the caller's inherited `CLAUDE_PID` names the session, accepted only if
    /// the caller and that process share the daemon's uid, that process is
    /// alive and is a Claude Code executable, and it started BEFORE the
    /// detached tree's root (the topmost ancestor under launchd). Every process
    /// in that tree inherited CLAUDE_PID from the session, so the session must
    /// predate the root; comparing against the caller instead would let a new
    /// session that reused the pid after an old tree's session ended hand its
    /// unlocks to that tree's next fresh child. The anchor (pid, path, start
    /// time) is the identity the daemon keys unlocks on.
    /// Otherwise the given fallback (which then prompts on its own).
    static func decide(walk: AncestryWalk, fallback: SessionAnchor?, environmentClaudePID: pid_t?, daemonUID: uid_t,
                       facts: (pid_t) -> ProcessFacts?) -> AnchorDecision {
        if let claude = walk.claudeAncestor { return AnchorDecision(anchor: claude, source: .claudeAncestor) }
        guard let root = walk.detachedRoot, let claudePID = environmentClaudePID else {
            return AnchorDecision(anchor: fallback, source: .fallback)
        }
        func rejected(_ reason: String) -> AnchorDecision {
            AnchorDecision(anchor: fallback, source: .environmentRejected(reason))
        }
        guard let caller = walk.caller else { return rejected("caller gone") }
        guard caller.uid == daemonUID else { return rejected("caller uid \(caller.uid) is not the daemon's") }
        guard claudePID > 1, let claude = facts(claudePID) else { return rejected("CLAUDE_PID \(claudePID) not alive") }
        guard claude.uid == daemonUID else { return rejected("CLAUDE_PID \(claudePID) uid \(claude.uid) is not the daemon's") }
        guard looksLikeClaudeCode(claude.path) else { return rejected("CLAUDE_PID \(claudePID) is not Claude Code") }
        guard claude.startedBefore(root) else {
            return rejected("CLAUDE_PID \(claudePID) started after the detached root \(root.pid)")
        }
        return AnchorDecision(anchor: claude.anchor, source: .environmentClaudePID)
    }

    /// The caller of a socket request and its anchor: the first Claude Code ancestor, else (when
    /// detached) the session named by the caller's `CLAUDE_PID`, else the
    /// immediate parent -- typically the login shell -- so running the CLI
    /// from a bare terminal still pins to *that* shell rather than being
    /// rejected outright.
    static func sessionCaller(forPeerPID peerPID: pid_t) -> Caller {
        let walk = walk(fromPeerPID: peerPID, facts: liveFacts)
        let decision = resolve(peerPID: peerPID, walk: walk, fallback: walk.immediateParent)
        return Caller(pid: peerPID, path: walk.caller?.path, decision: decision)
    }

    /// The anchor for ssh-agent requests. Inside Claude Code (or detached from
    /// it) it is the same as `sessionAnchor`. Outside, the immediate parent
    /// would be the wrong pin: ssh's parent is often git, or the outer ssh of
    /// a ProxyJump, which die within seconds -- so every `git push` would ask
    /// for Touch ID again. Instead the pin is the OUTERMOST shell above the
    /// caller: the terminal tab's login shell, so one unlock covers everything
    /// started from that tab and ends when the tab closes. With no shell above
    /// (a launchd job), it falls back to the immediate parent.
    static func terminalSessionAnchor(forPeerPID peerPID: pid_t) -> SessionAnchor? {
        let walk = walk(fromPeerPID: peerPID, facts: liveFacts)
        return resolve(peerPID: peerPID, walk: walk, fallback: walk.outermostShell ?? walk.immediateParent).anchor
    }

    private static func resolve(peerPID: pid_t, walk: AncestryWalk, fallback: SessionAnchor?) -> AnchorDecision {
        // The environment is read only when it can matter: detached, no Claude ancestor.
        let readsEnvironment = walk.claudeAncestor == nil && walk.endedAtLaunchd
        let daemonUID = getuid()
        let claudePID = readsEnvironment && walk.caller?.uid == daemonUID ? environmentClaudePID(of: peerPID) : nil
        let decision = decide(walk: walk, fallback: fallback, environmentClaudePID: claudePID,
                              daemonUID: daemonUID, facts: liveFacts)
        switch decision.source {
        case .environmentClaudePID:
            log("anchored detached pid \(peerPID) to Claude Code pid \(decision.anchor?.pid ?? 0) via CLAUDE_PID")
        case .environmentRejected(let reason):
            log("ignored CLAUDE_PID of detached pid \(peerPID): \(reason); anchored to its own parent chain")
        case .claudeAncestor, .fallback:
            break
        }
        return decision
    }

    /// `CLAUDE_PID` from the process's initial environment (KERN_PROCARGS2).
    static func environmentClaudePID(of pid: pid_t) -> pid_t? {
        guard let procArgs = procArgs(of: pid) else { return nil }
        return claudePID(inEnvironment: environment(fromProcArgs: procArgs))
    }

    static func claudePID(inEnvironment environment: [String]) -> pid_t? {
        let prefix = "CLAUDE_PID="
        guard let entry = environment.first(where: { $0.hasPrefix(prefix) }) else { return nil }
        return pid_t(entry.dropFirst(prefix.count))
    }

    private static func procArgs(of pid: pid_t) -> [UInt8]? {
        var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var size = 0
        guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > 4 else { return nil }
        var buffer = [UInt8](repeating: 0, count: size)
        guard sysctl(&mib, 3, &buffer, &size, nil, 0) == 0, size > 4 else { return nil }
        return Array(buffer[0..<size])
    }

    /// KERN_PROCARGS2 layout: argc, executable path, NUL padding, argc
    /// NUL-terminated args, then NUL-terminated `KEY=value` environment
    /// strings up to an empty string (or the end of the buffer).
    static func arguments(fromProcArgs buffer: [UInt8]) -> (arguments: [String], end: Int) {
        let size = buffer.count
        guard size > 4 else { return ([], size) }
        let argc = Int(buffer[0]) | Int(buffer[1]) << 8 | Int(buffer[2]) << 16 | Int(buffer[3]) << 24
        var index = 4
        while index < size, buffer[index] != 0 { index += 1 }
        while index < size, buffer[index] == 0 { index += 1 }
        var args: [String] = []
        while args.count < argc, index < size {
            let start = index
            while index < size, buffer[index] != 0 { index += 1 }
            args.append(String(decoding: buffer[start..<index], as: UTF8.self))
            index += 1
        }
        return (args, index)
    }

    static func environment(fromProcArgs buffer: [UInt8]) -> [String] {
        var index = arguments(fromProcArgs: buffer).end
        var environment: [String] = []
        while index < buffer.count, buffer[index] != 0 {
            let start = index
            while index < buffer.count, buffer[index] != 0 { index += 1 }
            environment.append(String(decoding: buffer[start..<index], as: UTF8.self))
            index += 1
        }
        return environment
    }

    /// The process's argv joined with spaces (KERN_PROCARGS2), for the Touch
    /// ID prompt: "ssh git@github.com git-receive-pack ..." tells the user what
    /// they are approving far better than a pid. Capped, control characters
    /// dropped, since it is shown in a system dialog.
    static func commandLine(of pid: pid_t) -> String? {
        guard let procArgs = procArgs(of: pid) else { return nil }
        var args = arguments(fromProcArgs: procArgs).arguments
        guard !args.isEmpty else { return nil }
        args[0] = (args[0] as NSString).lastPathComponent
        let joined = sanitizedForTerminal(args.joined(separator: " "))
        return joined.count > 160 ? String(joined.prefix(160)) + "…" : joined
    }

    /// Re-checks that the pinned anchor is still the same live process
    /// instance: same executable AND same start time, so a later process that
    /// reuses the pid — even one running the same binary — doesn't inherit it.
    static func isAnchorStillValid(_ anchor: SessionAnchor) -> Bool {
        executablePath(of: anchor.pid) == anchor.path && startTime(of: anchor.pid) == anchor.startTime
    }
}
