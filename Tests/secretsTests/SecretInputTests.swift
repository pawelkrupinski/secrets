import XCTest
@testable import secrets

final class SecretInputTests: XCTestCase {
    func testTrimsOneTrailingNewline() throws {
        XCTAssertEqual(try SecretInput.value(from: Data("abc\n".utf8)), "abc")
        XCTAssertEqual(try SecretInput.value(from: Data("abc\r\n".utf8)), "abc")
        XCTAssertEqual(try SecretInput.value(from: Data("abc".utf8)), "abc")
        XCTAssertEqual(try SecretInput.value(from: Data("line1\nline2\n".utf8)), "line1\nline2")
    }

    func testRefusesEmptyOrBlank() {
        XCTAssertThrowsError(try SecretInput.value(from: Data()))
        XCTAssertThrowsError(try SecretInput.value(from: Data("\n".utf8)))
        XCTAssertThrowsError(try SecretInput.value(from: Data("  \t\n".utf8)))
    }

    /// readLine() repairs invalid UTF-8 with U+FFFD: a different value, sealed as if right.
    func testRefusesInvalidUTF8() {
        XCTAssertThrowsError(try SecretInput.value(from: Data([0x61, 0xFF, 0x62])))
    }

    /// `!` in Claude Code: stdin is /dev/null, not a terminal and no input.
    func testStdinFromTheNullDeviceIsRefused() throws {
        let fd = open("/dev/null", O_RDONLY)
        defer { close(fd) }
        XCTAssertThrowsError(try SecretInput.fromStandardInput(fd: fd)) {
            XCTAssertTrue("\($0)".contains("--from-clipboard"), "\($0)")
        }
    }

    func testStdinFromAnEmptyPipeIsRefused() throws {
        var fds: [Int32] = [0, 0]
        XCTAssertEqual(pipe(&fds), 0)
        close(fds[1])
        defer { close(fds[0]) }
        XCTAssertThrowsError(try SecretInput.fromStandardInput(fd: fds[0]))
    }

    func testStdinFromAPipe() throws {
        var fds: [Int32] = [0, 0]
        XCTAssertEqual(pipe(&fds), 0)
        let bytes = Array("piped-value\n".utf8)
        XCTAssertEqual(write(fds[1], bytes, bytes.count), bytes.count)
        close(fds[1])
        defer { close(fds[0]) }
        XCTAssertEqual(try SecretInput.fromStandardInput(fd: fds[0]), "piped-value")
    }

    func testClipboardText() throws {
        XCTAssertEqual(try SecretInput.fromClipboardText("copied-token\n"), "copied-token")
        XCTAssertThrowsError(try SecretInput.fromClipboardText(nil))
        XCTAssertThrowsError(try SecretInput.fromClipboardText(""))
        XCTAssertThrowsError(try SecretInput.fromClipboardText("\n"))
    }
}
