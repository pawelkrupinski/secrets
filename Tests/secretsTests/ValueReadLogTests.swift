import XCTest
@testable import secrets

/// Every `get` leaves one daemon log line naming the value (namespace, key,
/// tags), the caller and how it was anchored -- served or not -- and never
/// any part of the value.
final class ValueReadLogTests: XCTestCase {
    let store = InMemorySecretItemStore()
    let value = "zq9Xw7Kv2Lp4"
    var lines: [String] = []
    var caller: Caller!
    var daemon: Daemon!

    override func setUpWithError() throws {
        // Anchored to this test process, so the daemon's live re-check of the
        // anchor (pid, path, start time) holds for the whole test.
        let anchor = try XCTUnwrap(ProcessAncestry.liveFacts(of: getpid())).anchor
        caller = Caller(pid: 4242, path: "/opt/example/bin/secrets",
                        decision: AnchorDecision(anchor: anchor, source: .environmentClaudePID))
        daemon = Daemon(store: store, authenticate: { _, _ in (true, nil) },
                        identify: { [unowned self] _ in caller }, log: { [unowned self] in
                            // Also printed, so the test output can be searched for fixture values.
                            print("daemon log: \($0)")
                            lines.append($0)
                        })
        try TaggedSecrets.set(namespace: "movies", key: "API_TOKEN", tags: [:], value: value, store: store)
    }

    func get(_ namespace: String, _ key: String) -> Response {
        daemon.handle(Request(op: "get", namespace: namespace, key: key, value: nil, tags: nil), peerPID: 4242)
    }

    var who: String { "pid 4242 (/opt/example/bin/secrets), anchor pid \(getpid()) via CLAUDE_PID" }

    func testAServedReadLogsOneLineWithoutTheValue() {
        XCTAssertTrue(daemon.handle(Request(op: "unlock", namespace: "movies", key: nil, value: nil, tags: nil), peerPID: 4242).ok)
        lines = []

        XCTAssertEqual(get("movies", "API_TOKEN").value, value)

        XCTAssertEqual(lines, ["read served: movies/API_TOKEN (untagged) for \(who)"])
    }

    func testALockedReadLogsARefusal() {
        XCTAssertNil(get("movies", "API_TOKEN").value)

        XCTAssertEqual(lines, ["read refused: movies/API_TOKEN (untagged) for \(who): locked — run `secrets unlock movies`"])
    }

    func testAReadOfAMissingKeyLogsAFailure() throws {
        XCTAssertTrue(daemon.handle(Request(op: "unlock", namespace: "movies", key: nil, value: nil, tags: nil), peerPID: 4242).ok)
        lines = []

        XCTAssertFalse(get("movies", "MISSING").ok)

        XCTAssertEqual(lines.count, 1)
        let line = try XCTUnwrap(lines.first)
        XCTAssertTrue(line.hasPrefix("read failed: movies/MISSING (untagged) for \(who): "), line)
    }

    /// A request detached from any Claude session is anchored to its own
    /// parent; the line says so, so a read through that path stands out.
    func testTheLineNamesAParentChainAnchor() {
        caller = Caller(pid: 4242, path: nil, decision: AnchorDecision(anchor: nil, source: .fallback))

        _ = get("movies", "API_TOKEN")

        XCTAssertEqual(lines, ["read refused: movies/API_TOKEN (untagged) for pid 4242 (exited), anchor none via parent: "
            + "locked — run `secrets unlock movies`"])
    }
}
