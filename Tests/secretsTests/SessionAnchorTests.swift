import XCTest
@testable import secrets

/// The anchor decision over injected process facts: a process detached from
/// its Claude Code session (reparented to launchd) is anchored to the session
/// its inherited `CLAUDE_PID` names, but only when that names a live,
/// same-uid Claude Code process that started before the detached tree's root.
final class SessionAnchorTests: XCTestCase {
    let daemonUID: uid_t = 501
    let claudePath = "/Users/someone/.local/share/claude/versions/2.1.0"

    func process(_ pid: pid_t, parent: pid_t, path: String, uid: uid_t = 501,
                 started: UInt64, micros: UInt64 = 0) -> ProcessFacts {
        ProcessFacts(pid: pid, parentPID: parent, uid: uid, path: path, startSeconds: started, startMicroseconds: micros)
    }

    func table(_ processes: [ProcessFacts]) -> (pid_t) -> ProcessFacts? {
        let byPID = Dictionary(uniqueKeysWithValues: processes.map { ($0.pid, $0) })
        return { byPID[$0] }
    }

    /// `secrets` (300) under an orphaned subshell (200) whose parent is launchd.
    func detachedDecision(claude: ProcessFacts?, caller: ProcessFacts? = nil, claudePID: pid_t = 100) -> AnchorDecision {
        let callerFacts = caller ?? process(300, parent: 200, path: "/usr/local/bin/secrets", started: 2_000)
        let subshell = process(200, parent: 1, path: "/bin/bash", started: 1_999)
        let facts = table([callerFacts, subshell] + (claude.map { [$0] } ?? []))
        let walk = ProcessAncestry.walk(fromPeerPID: 300, facts: facts)
        return ProcessAncestry.decide(walk: walk, fallback: walk.immediateParent, environmentClaudePID: claudePID,
                                      daemonUID: daemonUID, facts: facts)
    }

    func testDetachedCallerWithAValidClaudePIDIsAnchoredToThatSession() {
        let claude = process(100, parent: 50, path: claudePath, started: 1_000)
        let decision = detachedDecision(claude: claude)
        XCTAssertEqual(decision.source, .environmentClaudePID)
        XCTAssertEqual(decision.anchor, claude.anchor)
    }

    func testDetachedCallerKeepsItsOwnParentWhenClaudePIDIsDead() {
        let decision = detachedDecision(claude: nil)
        XCTAssertEqual(decision.source, .environmentRejected("CLAUDE_PID 100 not alive"))
        XCTAssertEqual(decision.anchor?.pid, 200)
    }

    func testDetachedCallerKeepsItsOwnParentWhenClaudePIDBelongsToAnotherUser() {
        let decision = detachedDecision(claude: process(100, parent: 50, path: claudePath, uid: 502, started: 1_000))
        XCTAssertEqual(decision.source, .environmentRejected("CLAUDE_PID 100 uid 502 is not the daemon's"))
        XCTAssertEqual(decision.anchor?.pid, 200)
    }

    func testDetachedCallerOfAnotherUserIsNotAnchoredFromItsEnvironment() {
        let claude = process(100, parent: 50, path: claudePath, started: 1_000)
        let caller = process(300, parent: 200, path: "/usr/local/bin/secrets", uid: 502, started: 2_000)
        let decision = detachedDecision(claude: claude, caller: caller)
        XCTAssertEqual(decision.source, .environmentRejected("caller uid 502 is not the daemon's"))
        XCTAssertEqual(decision.anchor?.pid, 200)
    }

    func testDetachedCallerKeepsItsOwnParentWhenClaudePIDIsNotClaudeCode() {
        let decision = detachedDecision(claude: process(100, parent: 50, path: "/bin/zsh", started: 1_000))
        XCTAssertEqual(decision.source, .environmentRejected("CLAUDE_PID 100 is not Claude Code"))
        XCTAssertEqual(decision.anchor?.pid, 200)
    }

    /// A newer `claude` that landed on the recycled pid after the caller started.
    func testDetachedCallerKeepsItsOwnParentWhenClaudePIDStartedAfterIt() {
        let decision = detachedDecision(claude: process(100, parent: 50, path: claudePath, started: 2_000, micros: 1))
        XCTAssertEqual(decision.source, .environmentRejected("CLAUDE_PID 100 started after the detached root 200"))
        XCTAssertEqual(decision.anchor?.pid, 200)
    }

    /// A long-lived detached tree keeps CLAUDE_PID after its session ended; a
    /// new session that reuses the pid after the tree's root started (but
    /// before this fresh caller) must not hand the caller its unlocks.
    func testDetachedCallerKeepsItsOwnParentWhenClaudePIDStartedAfterTheDetachedRoot() {
        let decision = detachedDecision(claude: process(100, parent: 50, path: claudePath, started: 1_999, micros: 1))
        XCTAssertEqual(decision.source, .environmentRejected("CLAUDE_PID 100 started after the detached root 200"))
        XCTAssertEqual(decision.anchor?.pid, 200)
    }

    /// The root is the topmost process under launchd, not the caller's parent.
    func testTheDetachedRootIsTheTopmostAncestorUnderLaunchd() {
        let facts = table([process(300, parent: 200, path: "/usr/local/bin/secrets", started: 2_000),
                           process(200, parent: 150, path: "/bin/zsh", started: 1_999),
                           process(150, parent: 1, path: "/bin/bash", started: 1_500)])
        XCTAssertEqual(ProcessAncestry.walk(fromPeerPID: 300, facts: facts).detachedRoot?.pid, 150)
    }

    /// A caller that is itself directly under launchd is its own root.
    func testACallerDirectlyUnderLaunchdIsItsOwnDetachedRoot() {
        let claude = process(100, parent: 50, path: claudePath, started: 1_000)
        let caller = process(300, parent: 1, path: "/usr/local/bin/secrets", started: 2_000)
        let facts = table([caller, claude])
        let walk = ProcessAncestry.walk(fromPeerPID: 300, facts: facts)
        XCTAssertEqual(walk.detachedRoot, caller)
        let decision = ProcessAncestry.decide(walk: walk, fallback: walk.immediateParent, environmentClaudePID: 100,
                                              daemonUID: daemonUID, facts: facts)
        XCTAssertEqual(decision.source, .environmentClaudePID)
        XCTAssertEqual(decision.anchor, claude.anchor)
    }

    func testDetachedCallerWithoutClaudePIDKeepsItsOwnParent() {
        let facts = table([process(300, parent: 200, path: "/usr/local/bin/secrets", started: 2_000),
                           process(200, parent: 1, path: "/bin/bash", started: 1_999)])
        let walk = ProcessAncestry.walk(fromPeerPID: 300, facts: facts)
        let decision = ProcessAncestry.decide(walk: walk, fallback: walk.immediateParent,
                                              environmentClaudePID: nil, daemonUID: daemonUID, facts: facts)
        XCTAssertEqual(decision.source, .fallback)
        XCTAssertEqual(decision.anchor?.pid, 200)
    }

    /// Ancestry wins: an attached caller whose environment names another live session.
    func testClaudeAncestorWinsOverTheEnvironment() {
        let ownSession = process(100, parent: 50, path: claudePath, started: 1_000)
        let otherSession = process(110, parent: 50, path: claudePath, started: 900)
        let facts = table([process(300, parent: 200, path: "/usr/local/bin/secrets", started: 2_000),
                           process(200, parent: 100, path: "/bin/zsh", started: 1_999),
                           ownSession, otherSession,
                           process(50, parent: 1, path: "/usr/bin/login", started: 10)])
        let walk = ProcessAncestry.walk(fromPeerPID: 300, facts: facts)
        let decision = ProcessAncestry.decide(walk: walk, fallback: walk.immediateParent,
                                              environmentClaudePID: 110, daemonUID: daemonUID, facts: facts)
        XCTAssertEqual(decision.source, .claudeAncestor)
        XCTAssertEqual(decision.anchor, ownSession.anchor)
    }

    /// A walk cut short (unreadable parent) is not "detached": the environment is not consulted.
    func testWalkThatDidNotReachLaunchdIgnoresTheEnvironment() {
        let claude = process(100, parent: 50, path: claudePath, started: 1_000)
        let facts = table([process(300, parent: 200, path: "/usr/local/bin/secrets", started: 2_000),
                           process(200, parent: 150, path: "/bin/bash", started: 1_999), claude])
        let walk = ProcessAncestry.walk(fromPeerPID: 300, facts: facts)
        XCTAssertFalse(walk.endedAtLaunchd)
        let decision = ProcessAncestry.decide(walk: walk, fallback: walk.immediateParent,
                                              environmentClaudePID: 100, daemonUID: daemonUID, facts: facts)
        XCTAssertEqual(decision.source, .fallback)
        XCTAssertEqual(decision.anchor?.pid, 200)
    }

    func testClaudePIDIsReadFromTheEnvironmentAfterTheArguments() {
        var buffer: [UInt8] = [2, 0, 0, 0]
        for string in ["/usr/local/bin/secrets", "", "", "secrets", "status", "HOME=/x", "CLAUDE_PID=4242", "Z=1"] {
            buffer += Array(string.utf8) + [0]
        }
        buffer += [0]
        let environment = ProcessAncestry.environment(fromProcArgs: buffer)
        XCTAssertEqual(environment, ["HOME=/x", "CLAUDE_PID=4242", "Z=1"])
        XCTAssertEqual(ProcessAncestry.arguments(fromProcArgs: buffer).arguments, ["secrets", "status"])
        XCTAssertEqual(ProcessAncestry.claudePID(inEnvironment: environment), 4242)
        XCTAssertNil(ProcessAncestry.claudePID(inEnvironment: ["CLAUDE_PID=x"]))
        XCTAssertNil(ProcessAncestry.claudePID(inEnvironment: ["NOT_CLAUDE_PID=1"]))
    }

    /// Read once: the walk reads each process on the chain once, and keeps the
    /// caller's own facts so the decision does not read the caller again.
    func testTheWalkReadsEachProcessOnceAndKeepsTheCaller() {
        let caller = process(300, parent: 200, path: "/usr/local/bin/secrets", started: 2_000)
        let known = table([caller, process(200, parent: 150, path: "/bin/zsh", started: 1_999),
                           process(150, parent: 1, path: "/bin/bash", started: 1_500)])
        var reads: [pid_t: Int] = [:]
        let walk = ProcessAncestry.walk(fromPeerPID: 300) { pid in
            reads[pid, default: 0] += 1
            return known(pid)
        }
        XCTAssertTrue(walk.endedAtLaunchd)
        XCTAssertEqual(reads, [300: 1, 200: 1, 150: 1])
        XCTAssertEqual(walk.caller, caller)
    }
}
