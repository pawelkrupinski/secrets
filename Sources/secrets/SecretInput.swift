import AppKit
import Darwin
import Foundation

enum SecretInputError: Error, CustomStringConvertible {
    case noInput
    case blank(source: String)
    case notUTF8(source: String)
    case tooLarge(source: String)
    case readFailed(Int32)
    case clipboardHasNoText

    var description: String {
        switch self {
        case .noInput:
            return "no value on stdin: it is not a terminal and sent nothing (Claude Code's `!` runs without one). "
                + "Pipe the value in (`secrets set NS KEY < file`), or copy it and use `--from-clipboard`."
        case .blank(let source):
            return "refusing to store an empty value (\(source) held only whitespace)"
        case .notUTF8(let source):
            return "refusing to store \(source): it is not valid UTF-8"
        case .tooLarge(let source):
            return "refusing to store \(source): over \(SecretInput.maximumBytes) bytes"
        case .readFailed(let code):
            return "reading stdin failed (\(String(cString: strerror(code)))) -- nothing stored"
        case .clipboardHasNoText:
            return "the clipboard holds no text -- copy the value first"
        }
    }
}

/// A value that is empty or only whitespace is never a secret: it is what a
/// `set` with no input reads. Both the CLI and the daemon refuse one.
func isBlankSecret(_ value: String) -> Bool {
    value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
}

/// Where `secrets set` gets the value it sends to the daemon. Every path ends
/// in `value(from:)`, which refuses rather than hands on an empty, partial or
/// re-encoded value.
enum SecretInput {
    static let maximumBytes = 1 << 20

    /// Bytes -> value: strict UTF-8 (readLine() would swap bad bytes for
    /// U+FFFD and seal a different value), one trailing newline (LF or CRLF)
    /// removed, blank refused.
    static func value(from data: Data, source: String = "the input") throws -> String {
        guard data.count <= maximumBytes else { throw SecretInputError.tooLarge(source: source) }
        guard var text = String(data: data, encoding: .utf8) else { throw SecretInputError.notUTF8(source: source) }
        // One Character: Swift reads CRLF as a single grapheme, so this drops "\r\n" whole.
        if text.last?.isNewline == true { text.removeLast() }
        guard !isBlankSecret(text) else { throw SecretInputError.blank(source: source) }
        return text
    }

    /// From a terminal: prompts with echo off and takes one line (Enter ends
    /// it; a multi-line value goes in by the clipboard or a pipe). From
    /// anything else: reads to EOF, and an input that sends nothing
    /// (/dev/null, a closed pipe) is refused -- it is how a `set` without a
    /// terminal used to store "".
    static func fromStandardInput(fd: Int32 = 0) throws -> String {
        guard isatty(fd) != 0 else {
            let data = try readAll(fd)
            guard !data.isEmpty else { throw SecretInputError.noInput }
            return try value(from: data, source: "stdin")
        }
        var original = termios()
        tcgetattr(fd, &original)
        var quiet = original
        quiet.c_lflag &= ~tcflag_t(ECHO)
        tcsetattr(fd, TCSANOW, &quiet)
        defer {
            tcsetattr(fd, TCSANOW, &original)
            FileHandle.standardError.write("\n".data(using: .utf8)!)
        }
        FileHandle.standardError.write("Enter value (input hidden, Enter to finish): ".data(using: .utf8)!)
        return try value(from: try readLine(fd), source: "the typed value")
    }

    /// The question a terminal `set` asks when the clipboard holds text. It
    /// names the length only, never any of the value.
    static func clipboardQuestion(length: Int) -> String {
        "Use the value on the clipboard (\(length) characters)? [Y/n] "
    }

    /// The answer to `clipboardQuestion`: Enter or yes takes the clipboard,
    /// no types the value instead; anything else is asked again (nil).
    static func takesClipboard(answer: String) -> Bool? {
        switch answer.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "", "y", "yes": return true
        case "n", "no": return false
        default: return nil
        }
    }

    /// At a terminal with text on the clipboard: asks whether to store it,
    /// until answered. True takes the clipboard.
    static func askTakesClipboard(length: Int, fd: Int32 = 0) throws -> Bool {
        while true {
            FileHandle.standardError.write(clipboardQuestion(length: length).data(using: .utf8)!)
            let line = try readLine(fd)
            if line.isEmpty { throw SecretInputError.noInput }  // end of input (Ctrl-D, closed): never read as Enter
            if let answer = takesClipboard(answer: String(decoding: line, as: UTF8.self)) { return answer }
        }
    }

    static func fromClipboardText(_ text: String?) throws -> String {
        guard let text else { throw SecretInputError.clipboardHasNoText }
        return try value(from: Data(text.utf8), source: "the clipboard")
    }

    /// The general pasteboard's text, and its change count (so a later clear
    /// only clears what was read, not something copied since).
    static func readClipboard() throws -> (value: String, changeCount: Int) {
        let pasteboard = NSPasteboard.general
        return (try fromClipboardText(pasteboard.string(forType: .string)), pasteboard.changeCount)
    }

    /// Returns false when the clipboard changed after it was read and so was left alone.
    static func clearClipboard(ifUnchangedSince changeCount: Int) -> Bool {
        let pasteboard = NSPasteboard.general
        guard pasteboard.changeCount == changeCount else { return false }
        pasteboard.clearContents()
        return true
    }

    /// To the first newline (kept, `value(from:)` drops it) or EOF; a read
    /// error is an error, never a truncated value.
    static func readLine(_ fd: Int32) throws -> Data {
        var data = Data()
        var byte: UInt8 = 0
        while true {
            let count = read(fd, &byte, 1)
            if count == 0 { return data }
            if count < 0 {
                if errno == EINTR { continue }
                throw SecretInputError.readFailed(errno)
            }
            data.append(byte)
            if byte == UInt8(ascii: "\n") { return data }
            if data.count > maximumBytes { throw SecretInputError.tooLarge(source: "the typed value") }
        }
    }

    /// To EOF; a read error is an error, never a truncated value.
    private static func readAll(_ fd: Int32) throws -> Data {
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        while true {
            let count = read(fd, &buffer, buffer.count)
            if count == 0 { return data }
            if count < 0 {
                if errno == EINTR { continue }
                throw SecretInputError.readFailed(errno)
            }
            data.append(contentsOf: buffer[0..<count])
            if data.count > maximumBytes { throw SecretInputError.tooLarge(source: "stdin") }
        }
    }
}
