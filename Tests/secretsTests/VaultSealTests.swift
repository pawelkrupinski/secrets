import CryptoKit
import XCTest
@testable import secrets

final class VaultSealTests: XCTestCase {
    let key = P256.KeyAgreement.PrivateKey()

    func testRoundTrip() throws {
        let sealed = try VaultSeal.seal("token-123", service: "s", account: "A", with: key)
        XCTAssertTrue(VaultSeal.isSealed(sealed))
        XCTAssertEqual(try VaultSeal.open(sealed, service: "s", account: "A", with: key), "token-123")
    }

    /// An empty plaintext seals to the shortest valid blob (65-byte ephemeral
    /// key + 12 nonce + 16 tag). `open` rejected exactly that length, so an
    /// empty value written by `set` came back as "does not open (damaged…)".
    func testEmptyPlaintextOpens() throws {
        let sealed = try VaultSeal.seal("", service: "s", account: "A", with: key)
        XCTAssertEqual(try VaultSeal.open(sealed, service: "s", account: "A", with: key), "")
    }

    func testOtherItemDoesNotOpen() throws {
        let sealed = try VaultSeal.seal("token-123", service: "s", account: "A", with: key)
        XCTAssertThrowsError(try VaultSeal.open(sealed, service: "s", account: "B", with: key))
    }
}
