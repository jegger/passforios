//
//  StorePublicKeysTest.swift
//  passKitTests
//

import XCTest

@testable import passKit

final class StorePublicKeysTest: XCTestCase {
    private let rsa2048Fingerprint = "4712286271220DB299883EA7062E678DA1024DAE"
    private let rsa4096Fingerprint = "787EAE1A5FA3E749AA34CC6AA0645EBED862027E"

    /// `.gpg-id` the way gopass writes it: long key IDs with a 0x prefix.
    private var gopassGPGID: String {
        "0x062E678DA1024DAE\n0xA0645EBED862027E\n"
    }

    private var storeURL: URL!

    override func setUpWithError() throws {
        storeURL = FileManager.default.temporaryDirectory.appendingPathComponent("StorePublicKeysTest-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: storeURL.appendingPathComponent(".public-keys"), withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: storeURL)
    }

    private func write(_ content: String, to path: String) throws {
        try content.write(to: storeURL.appendingPathComponent(path), atomically: true, encoding: .utf8)
    }

    func testReadsTwoKeysAndMatchesGPGID() throws {
        try write(gopassGPGID, to: ".gpg-id")
        try write(PGP_RSA2048_PUBLIC_KEY, to: ".public-keys/0x062E678DA1024DAE")
        try write(PGP_RSA4096_PUBLIC_KEY, to: ".public-keys/0xA0645EBED862027E")

        let report = try StorePublicKeys.read(storeURL: storeURL)

        XCTAssertEqual(report.candidates.map(\.fingerprint), [rsa2048Fingerprint, rsa4096Fingerprint])
        XCTAssertEqual(report.listedKeys.count, 2)
        XCTAssertTrue(report.unlistedKeys.isEmpty)
        XCTAssertTrue(report.missingRecipients.isEmpty)
        XCTAssertTrue(report.unreadableFiles.isEmpty)
        XCTAssertEqual(report.candidates[0].matchedRecipients, ["0x062E678DA1024DAE"])
        XCTAssertFalse(report.candidates[0].userIDs.isEmpty)
        XCTAssertTrue(StorePublicKeys.isAvailable(in: storeURL))

        // The import text holds both keys and is readable by the app's key store.
        let keychain = DictBasedKeychain()
        try KeyFileManager(keyType: PGPKey.PUBLIC, keyPath: "", keyHandler: keychain.add).importKey(from: report.armoredKeysToImport)
        try KeyFileManager(keyType: PGPKey.PRIVATE, keyPath: "", keyHandler: keychain.add).importKey(from: "")
        let agent = PGPAgent(keyStore: keychain)
        try agent.initKeys()
        XCTAssertEqual(Set(try agent.getKeyID().map { $0.uppercased() }), [rsa2048Fingerprint, rsa4096Fingerprint])
    }

    func testKeyNotInGPGIDIsExcluded() throws {
        let report = StorePublicKeys.analyze(
            files: [
                (name: "0x062E678DA1024DAE", content: PGP_RSA2048_PUBLIC_KEY),
                (name: "intruder", content: PGP_ED25519_PUBLIC_KEY),
            ],
            gpgIDFileContent: "0x062E678DA1024DAE\n"
        )
        XCTAssertEqual(report.listedKeys.map(\.fingerprint), [rsa2048Fingerprint])
        XCTAssertEqual(report.unlistedKeys.map(\.fileName), ["intruder"])
        XCTAssertFalse(report.armoredKeysToImport.contains(PGP_ED25519_PUBLIC_KEY.trimmingCharacters(in: .whitespacesAndNewlines)))
        XCTAssertTrue(report.armoredKeysToImport.contains(PGP_RSA2048_PUBLIC_KEY.trimmingCharacters(in: .whitespacesAndNewlines)))
    }

    func testMissingRecipientIsReported() {
        let report = StorePublicKeys.analyze(
            files: [(name: "0x062E678DA1024DAE", content: PGP_RSA2048_PUBLIC_KEY)],
            gpgIDFileContent: "0x062E678DA1024DAE\n0x1111222233334444\n"
        )
        XCTAssertEqual(report.missingRecipients, ["0x1111222233334444"])
        XCTAssertEqual(report.listedKeys.count, 1)
    }

    func testMatchesFullFingerprintsAndReportsUnreadableFiles() {
        let report = StorePublicKeys.analyze(
            files: [
                (name: "a", content: PGP_RSA4096_PUBLIC_KEY),
                (name: "garbage", content: "not a key"),
            ],
            gpgIDFileContent: "\(rsa4096Fingerprint)\n"
        )
        XCTAssertEqual(report.listedKeys.map(\.fingerprint), [rsa4096Fingerprint])
        XCTAssertEqual(report.unreadableFiles, ["garbage"])
        XCTAssertTrue(report.missingRecipients.isEmpty)
    }

    func testMissingDirectoryOrGPGID() throws {
        try FileManager.default.removeItem(at: storeURL.appendingPathComponent(".public-keys"))
        XCTAssertThrowsError(try StorePublicKeys.read(storeURL: storeURL)) { error in
            XCTAssertEqual(error as? StorePublicKeys.ReadError, .noPublicKeysDirectory)
        }
        XCTAssertFalse(StorePublicKeys.isAvailable(in: storeURL))
        try FileManager.default.createDirectory(at: storeURL.appendingPathComponent(".public-keys"), withIntermediateDirectories: true)
        XCTAssertThrowsError(try StorePublicKeys.read(storeURL: storeURL)) { error in
            XCTAssertEqual(error as? StorePublicKeys.ReadError, .noGPGIDFile)
        }
    }

    func testFingerprintFormatting() {
        XCTAssertEqual(
            StorePublicKeys.format(fingerprint: "E8EE595DA71417101F52D67549FE749C8D8B5FFF"),
            "E8EE 595D A714 1710 1F52  D675 49FE 749C 8D8B 5FFF"
        )
    }
}
