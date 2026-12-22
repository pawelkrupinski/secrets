import XCTest
@testable import secrets

final class UnlockIfLockedTests: XCTestCase {
    private func answering(_ answers: [String: Response]) -> (send: (Request) -> Response, asked: () -> [String]) {
        var asked: [String] = []
        return ({ request in
            asked.append(request.op)
            return answers[request.op]!
        }, { asked })
    }

    private func response(ok: Bool, locked: Bool?, error: String? = nil) -> Response {
        Response(ok: ok, value: nil, keys: nil, locked: locked, error: error)
    }

    func testAnUnlockedNamespaceIsNotUnlockedAgain() {
        let daemon = answering(["status": response(ok: true, locked: false)])
        XCTAssertNil(unlockIfLocked("bitcashier", send: daemon.send))
        XCTAssertEqual(daemon.asked(), ["status"])
    }

    /// The 2026-12-22 case: `set` on a locked namespace said "run `secrets unlock`" after the question.
    func testALockedNamespaceIsUnlockedWithTouchID() {
        let daemon = answering(["status": response(ok: true, locked: true), "unlock": response(ok: true, locked: false)])
        XCTAssertNil(unlockIfLocked("bitcashier", send: daemon.send))
        XCTAssertEqual(daemon.asked(), ["status", "unlock"])
    }

    func testARefusedUnlockIsTheReason() {
        let daemon = answering([
            "status": response(ok: true, locked: true),
            "unlock": response(ok: false, locked: true, error: "Touch ID cancelled"),
        ])
        XCTAssertEqual(unlockIfLocked("bitcashier", send: daemon.send), "Touch ID cancelled")
    }

    /// A status that does not say is read as locked: an unlock prompt, never a set that then fails.
    func testAStatusWithNoAnswerIsReadAsLocked() {
        let daemon = answering(["status": response(ok: true, locked: nil), "unlock": response(ok: true, locked: false)])
        XCTAssertNil(unlockIfLocked("bitcashier", send: daemon.send))
        XCTAssertEqual(daemon.asked(), ["status", "unlock"])
    }
}
