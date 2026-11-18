import XCTest
@testable import secrets

final class TaggedSecretsTests: XCTestCase {
    let store = InMemorySecretItemStore()

    func testSetThenGet() throws {
        try TaggedSecrets.set(namespace: "movies", key: "K", tags: [:], value: "v1", store: store)
        XCTAssertEqual(try TaggedSecrets.get(namespace: "movies", key: "K", tags: [:], store: store), "v1")
    }

    /// `! secrets set …` had no stdin: the CLI read "" and the daemon sealed it.
    func testSetRefusesAnEmptyValueAndStoresNothing() {
        XCTAssertThrowsError(try TaggedSecrets.set(namespace: "movies", key: "K", tags: [:], value: "", store: store))
        XCTAssertThrowsError(try TaggedSecrets.set(namespace: "movies", key: "K", tags: [:], value: " \n", store: store))
        XCTAssertTrue(store.raw.isEmpty)
    }

    func testSetRefusesEmptyOverAnExistingValueAndKeepsIt() throws {
        try TaggedSecrets.set(namespace: "movies", key: "K", tags: [:], value: "v1", store: store)
        XCTAssertThrowsError(try TaggedSecrets.set(namespace: "movies", key: "K", tags: [:], value: "", store: store))
        XCTAssertEqual(try TaggedSecrets.get(namespace: "movies", key: "K", tags: [:], store: store), "v1")
    }

    /// `ok` only when what was written opens again to the same value.
    func testSetFailsWhenTheWriteDoesNotReadBack() {
        store.damageWrites = true
        XCTAssertThrowsError(try TaggedSecrets.set(namespace: "movies", key: "K", tags: [:], value: "v1", store: store)) {
            XCTAssertTrue("\($0)".contains("read back"), "\($0)")
        }
    }

    /// An empty value already in the vault (sealed before this fix) is an
    /// error on `get`, never an empty env var handed to `secrets run`.
    func testGetRefusesAStoredEmptyValue() throws {
        try store.set(namespace: "movies", key: "K", value: "")
        XCTAssertThrowsError(try TaggedSecrets.get(namespace: "movies", key: "K", tags: [:], store: store)) {
            XCTAssertTrue("\($0)".contains("empty"), "\($0)")
        }
    }

    /// Re-setting a broken key must work: the owner's way out.
    func testSetReplacesABrokenValue() throws {
        try store.set(namespace: "movies", key: "K", value: "")
        try TaggedSecrets.set(namespace: "movies", key: "K", tags: [:], value: "v2", store: store)
        XCTAssertEqual(try TaggedSecrets.get(namespace: "movies", key: "K", tags: [:], store: store), "v2")
    }


    func testDoctorNamesBrokenItemsWithoutTheirValues() throws {
        try TaggedSecrets.set(namespace: "movies", key: "GOOD", tags: [:], value: "good-value", store: store)
        try TaggedSecrets.set(namespace: "movies", key: "TAGGED", tags: ["env": "prod"], value: "tagged-value", store: store)
        try store.set(namespace: "movies", key: "EMPTY", value: "")
        store.raw["movies/DAMAGED"] = VaultSeal.prefix + "AAAA"

        let report = TaggedSecrets.doctor(namespace: "movies", keys: nil, store: store)
        XCTAssertEqual(report.map(\.key), ["DAMAGED", "EMPTY", "GOOD", "TAGGED"])
        XCTAssertEqual(report.filter { $0.problem != nil }.map(\.key), ["DAMAGED", "EMPTY"])
        for entry in report {
            XCTAssertFalse(entry.line.contains("good-value") || entry.line.contains("tagged-value"), entry.line)
        }
        XCTAssertEqual(TaggedSecrets.doctor(namespace: "movies", keys: ["GOOD"], store: store).map(\.key), ["GOOD"])
    }
}
