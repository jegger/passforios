//
//  PasswordStoreRecipientsTest.swift
//  passKitTests
//
//  New entries in a store shared by several keys are encrypted to every .gpg-id recipient, in the layout
//  the app uses on a device: the store in an app group container under /private/var, an entry in a
//  subdirectory, keys imported from the store's .public-keys as public keys only (hardware token mode).
//

import XCTest

@testable import passKit

final class PasswordStoreRecipientsTest: XCTestCase {
    // Two keys shaped like the token keys: an RSA primary key [SC] with an [A] and an [E] subkey.
    private let fingerprintA = "F148F626AF564E4EAF152DC839081DBEA2875A47"
    private let encryptionSubkeyA = "32FC8CEDAD5F848E"
    private let fingerprintB = "BBDF78339C5B3679CC8B6B6115947B2D3BBFDCDB"
    private let encryptionSubkeyB = "68DE94CC4EAAE099"
    /// As gopass writes it: long key IDs with 0x, one per line, trailing newline.
    private let gopassGPGID = "0x39081DBEA2875A47\n0x15947B2D3BBFDCDB\n"

    private var containerURL: URL!
    private var storeURL: URL!

    override func setUpWithError() throws {
        try super.setUpWithError()
        // /private/tmp, like the device's /private/var, is also reachable without /private: this is what
        // broke finding .gpg-id for an entry not written yet.
        containerURL = URL(fileURLWithPath: "/private/tmp", isDirectory: true).appendingPathComponent("passforios-test-\(UUID().uuidString)", isDirectory: true)
        storeURL = containerURL.appendingPathComponent("Library/password-store/")
        do {
            try FileManager.default.createDirectory(at: storeURL.appendingPathComponent("websites"), withIntermediateDirectories: true)
        } catch {
            throw XCTSkip("/private/tmp is not writable here: \(error)")
        }
        XCTAssertTrue(storeURL.absoluteString.hasSuffix("/"))
        try write(gopassGPGID, to: ".gpg-id")
        try write(Self.publicKeyA, to: ".public-keys/0x39081DBEA2875A47")
        try write(Self.publicKeyB, to: ".public-keys/0x15947B2D3BBFDCDB")
        Defaults.isEnableGPGIDOn = false
    }

    override func tearDown() {
        if let containerURL {
            try? FileManager.default.removeItem(at: containerURL)
        }
        AppKeychain.shared.removeAllContent()
        PGPAgent.shared.uninitKeys()
        Defaults.removeAll()
        super.tearDown()
    }

    // MARK: - Helpers

    private func write(_ text: String, to relativePath: String) throws {
        let url = storeURL.appendingPathComponent(relativePath)
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try text.write(to: url, atomically: true, encoding: .utf8)
    }

    /// Imports the keys the way "Import from Password Store" does.
    private func importFromPasswordStore() throws {
        let report = try StorePublicKeys.read(storeURL: storeURL)
        XCTAssertEqual(report.missingRecipients, [])
        try KeyFileManager.PublicPGP.importKey(from: report.armoredKeysToImport)
        try KeyFileManager.PrivatePGP.importKey(from: "")
        try PGPAgent.shared.initKeys()
    }

    private func importPublicKeys(_ armored: String) throws {
        try KeyFileManager.PublicPGP.importKey(from: armored)
        try KeyFileManager.PrivatePGP.importKey(from: "")
        try PGPAgent.shared.initKeys()
    }

    private func packetKeyIDs(_ encrypted: Data) throws -> [String] {
        let binary = try XCTUnwrap(createPGPMessage(from: encrypted)?.getBinary())
        return try OpenPGPKeyPackets.sessionKeyPackets(in: binary).map(\.keyIDHex)
    }

    private func newEntry(_ path: String = "websites/foo.com.gpg") -> Password {
        Password(name: "foo.com", path: path, plainText: "secret\nuser: me\n")
    }

    // MARK: - Finding the recipients

    func testFindsRootGPGIDForNewEntryInSubdirectory() {
        let store = PasswordStore(url: storeURL)
        XCTAssertEqual(store.gpgRecipients(for: newEntry()), ["0x39081DBEA2875A47", "0x15947B2D3BBFDCDB"])
        XCTAssertEqual(store.gpgRecipients(for: newEntry("foo.com.gpg")), ["0x39081DBEA2875A47", "0x15947B2D3BBFDCDB"])
        XCTAssertEqual(store.gpgRecipients(for: newEntry("a/b/c/foo.com.gpg")), ["0x39081DBEA2875A47", "0x15947B2D3BBFDCDB"])
    }

    func testNearestNonEmptyGPGIDWins() throws {
        try write("0x39081DBEA2875A47\n", to: "websites/.gpg-id")
        try write("# nothing here\n\n", to: "websites/private/.gpg-id")
        let store = PasswordStore(url: storeURL)
        XCTAssertEqual(store.gpgRecipients(for: newEntry()), ["0x39081DBEA2875A47"])
        XCTAssertEqual(store.gpgRecipients(for: newEntry("websites/private/foo.com.gpg")), ["0x39081DBEA2875A47"])
        XCTAssertEqual(store.gpgRecipients(for: newEntry("other/foo.com.gpg")), ["0x39081DBEA2875A47", "0x15947B2D3BBFDCDB"])
    }

    // MARK: - Encrypting a new entry

    func testNewEntryIsEncryptedToEveryRecipient() throws {
        try importFromPasswordStore()
        for gpgIDSetting in [false, true] {
            Defaults.isEnableGPGIDOn = gpgIDSetting
            let encrypted = try PasswordStore(url: storeURL).encrypt(password: newEntry())
            XCTAssertEqual(try packetKeyIDs(encrypted).sorted(), [encryptionSubkeyA, encryptionSubkeyB].sorted(), "isEnableGPGIDOn: \(gpgIDSetting)")
        }
    }

    func testPickedKeyIsIgnoredWhenThereAreSeveralRecipients() throws {
        try importFromPasswordStore()
        Defaults.isEnableGPGIDOn = true
        let encrypted = try PasswordStore(url: storeURL).encrypt(password: newEntry(), keyID: fingerprintA)
        XCTAssertEqual(try packetKeyIDs(encrypted).sorted(), [encryptionSubkeyA, encryptionSubkeyB].sorted())
    }

    func testMissingRecipientKeyRefusesInsteadOfUsingFirstKey() throws {
        try importPublicKeys(Self.publicKeyA)
        XCTAssertThrowsError(try PasswordStore(url: storeURL).encrypt(password: newEntry())) {
            XCTAssertEqual($0 as? AppError, AppError.pgpPublicKeyNotFound(keyID: "0x15947B2D3BBFDCDB"))
        }
    }

    func testSingleUnknownRecipientRefusesInsteadOfUsingOnlyKey() throws {
        try write("0xDEADBEEFDEADBEEF\n", to: ".gpg-id")
        try importPublicKeys(Self.publicKeyA)
        XCTAssertThrowsError(try PasswordStore(url: storeURL).encrypt(password: newEntry())) {
            XCTAssertEqual($0 as? AppError, AppError.pgpPublicKeyNotFound(keyID: "0xDEADBEEFDEADBEEF"))
        }
    }

    func testWithoutGPGIDTheFirstKeyIsStillUsed() throws {
        try FileManager.default.removeItem(at: storeURL.appendingPathComponent(".gpg-id"))
        try importPublicKeys(Self.publicKeyA)
        let encrypted = try PasswordStore(url: storeURL).encrypt(password: newEntry())
        XCTAssertEqual(try packetKeyIDs(encrypted), [encryptionSubkeyA])
    }

    // MARK: - Checking the key packets before saving

    func testVerifyAcceptsOnePacketPerRecipient() throws {
        try importFromPasswordStore()
        let armored = Self.publicKeyA + "\n" + Self.publicKeyB
        let both = try PGPAgent.shared.encrypt(plainData: Data("x".utf8), recipients: [fingerprintA, fingerprintB])
        XCTAssertNoThrow(try GPGRecipients.verifySessionKeyPackets(in: both, recipientFingerprints: [fingerprintA, fingerprintB], armoredKeys: armored))
    }

    func testVerifyRefusesAMissingRecipient() throws {
        try importFromPasswordStore()
        let armored = Self.publicKeyA + "\n" + Self.publicKeyB
        let onlyA = try PGPAgent.shared.encrypt(plainData: Data("x".utf8), keyID: fingerprintA)
        XCTAssertThrowsError(try GPGRecipients.verifySessionKeyPackets(in: onlyA, recipientFingerprints: [fingerprintA, fingerprintB], armoredKeys: armored)) {
            guard case let AppError.encryptionRecipients(message) = $0 else {
                return XCTFail("unexpected error \($0)")
            }
            XCTAssertTrue(message.contains(self.fingerprintB), message)
        }
    }

    func testVerifyRefusesAnExtraRecipient() throws {
        try importFromPasswordStore()
        let armored = Self.publicKeyA + "\n" + Self.publicKeyB
        let both = try PGPAgent.shared.encrypt(plainData: Data("x".utf8), recipients: [fingerprintA, fingerprintB])
        XCTAssertThrowsError(try GPGRecipients.verifySessionKeyPackets(in: both, recipientFingerprints: [fingerprintA], armoredKeys: armored)) {
            guard case let AppError.encryptionRecipients(message) = $0 else {
                return XCTFail("unexpected error \($0)")
            }
            XCTAssertTrue(message.contains(self.encryptionSubkeyB), message)
        }
    }

    // MARK: - Fixtures (throwaway keys, no secret parts)

    private static let publicKeyA = """
    -----BEGIN PGP PUBLIC KEY BLOCK-----

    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
    =B4eH
    -----END PGP PUBLIC KEY BLOCK-----
    """

    private static let publicKeyB = """
    -----BEGIN PGP PUBLIC KEY BLOCK-----

    mQENBGscdT0BCADhYRdGMuvojQQlLm7igTa3LxrAatVirG6Egkvxd7G8+++UGQ9l
    FIZAhpPlWRiJXJm0EL+BEDbwuT2xu8B50uAGFYxAK+0vIEU77Vx2Y6WSgt1nxZpO
    fjUeEDwDy3l6Logc5JjXHs95ynp9x4cdfC6RxpihvRw8KXcM5XJ3CWKSI0zqeI3k
    /EBo5s53LBK8LqgxIxpR+KbCqJszjJH7B4kA7B+17SyxkVDKTOJPVm0h/MuGPPj5
    lEW+PkyfZi+nLxfHPTWwqHzSganI25zNzyzdnQSJpDxBNQpSQixEhvFDm+777z+B
    5+d37VG7xQffm9S+jWoUq320Trata0USSpizABEBAAG0KlRlc3QgUmVjaXBpZW50
    IEIgPHJlY2lwaWVudC1CQGV4YW1wbGUuY29tPokBTgQTAQgAOBYhBLvfeDOcWzZ5
    zItrYRWUey07v9zbBQJrHHU9AhsDBQsJCAcCBhUKCQgLAgQWAgMBAh4BAheAAAoJ
    EBWUey07v9zb5EEH/jPAYu+4+RSI32Y6Ey+AoT5r9vnm9w1UgxGN7yrjw1uhsE/I
    qroHQEdtLvbETZYEXrrYLgaSALoACTd+Fzk65zlAJuGJ0k1cJItYGkUO8nNREk7o
    yaVWzlOmBsGHbpmxgV9T8qF9w+mz7BKl1YfMOjXtY5eGHKXZKKtNMkfWsdMudobC
    DyvPEonCOogpJ7/0XRw5fc5WyFjdwBzYkr4nOo/XRdjDj0SmLKeWU6pr1YWLMh3s
    FCEmTVAYpDPgSoV/qu+a2pFNqx+FfoW0/z9QtZOkJmixuSqwHxpKGW9iHi8+brI/
    gr+Yi2a46ty5OvD1WWVMT6xgYJySNC88976y0Tm5AQ0Eaxx1PQEIAOWVQagG5Cih
    yh1E5Qv6PxbGagWxGjIjHWXN1bKX5t1X3KxMhgYNJ8KzTYgFzv1A0U1i7bVdQQ10
    CqVasdvT1F8BMCS1EmVpzmXXHbSjWLB/rl0sGMhtRJ2WtqdWYnIgYoGu/Oo8ckfw
    lNRYx9vvCqkQT39N4D/KD9FcnqASSZRIu0xVC3c3GQE3lsrmAcyN699UnKlfCJn7
    FmJSpXlPCUUgDhSVjro6Ckrgjt4L3tbDdJy9OlKPhhS4ZN7Os8HS8w+LSrYajsB+
    TxfWGItSib2ooD2FX+OtOXGI0IEVpF41Kw/5hMxdvCb3YatiHhajMVTQJhq5dqXx
    SjHQrUQv7ckAEQEAAYkBNgQYAQgAIBYhBLvfeDOcWzZ5zItrYRWUey07v9zbBQJr
    HHU9AhsgAAoJEBWUey07v9zbSDMIAMVZ/bjFZ1AIXGiAlmZWi/Ox5QsUCsshIzXc
    8givDi/dED4el99E2aehJeaNyhZRV+NeXUboiKBt5XXW0wSpY1CjZ2Q0mqO7qM5l
    v23r9YKEc1VJdIdl+A/ljqLRx9YSRko9MTqqAtgUFP1/REAz/AeXVpRUpRS8/FGD
    AX/TTQYpwEzTM8CMbsCbtcAtuT+wXEMn8ANJFVWzr1hV1cNLDwIMjbWDouLNs9hN
    CDdtJ/EFoQzu+zvXuT02QVLHWhlH9RijiC+FQ7zi0CT1ulFxCPbsTpM7ey5oUEtT
    GfoIgyojeLcHkTmWucHrdGMcDVQBjbvVHBmYLSK9z/o15JRuuy25AQ0Eaxx1PQEI
    AMdyxdQd0Lky0zCBszYvPa+TmbzMwYrIRk5A9icTPpu6K8m9mvwq2dAqqNF0MWkw
    4I2sslnGypvoOCW517rw9sWPXrQc8Il6Pr2XiMdxot6vIVvZpw6ATI9BuoICJX4x
    pA8FnaitQI1uSuq8sxknw9lFnkJN4xz1iB8k9yP0dPdHIJ51X9ZjMHbtnosqaxI0
    GVpqreVlUIkvIb9NOsBlLNympT4vx6oCRyKLf9y3hai/Zn77LhEbnUb05Lb3mJL7
    rGTAG8p6dumIduItPgH4c+vg6QqybryD2YMOfcGonbFWEP6D0ppiC81xblXmnNCw
    EVJ/H+yiEWiYU4Pz8JdWlREAEQEAAYkBNgQYAQgAIBYhBLvfeDOcWzZ5zItrYRWU
    ey07v9zbBQJrHHU9AhsMAAoJEBWUey07v9zbv6QH/3WroT85OKmvWb+hDNRTEjh2
    Qy2vVNIz4DueGdsU3wO2S7pHA5pyUMMEi8YOzVcVWXZOw810inYOdfMvvFJaufhA
    exF5+uHAaizc9A7wVDZd9DMIjgCLjJfV3Fa1+iu0eRKDTv0wGwvCWwNsBUqzFBQh
    NidtftaYv4UZ2VtRFc5N9T2VEqKpnaYfXh5ToeHv1skbdYjs2JJmwBgkZLyGiKNx
    RsAMHOnUElummni2nfUgPVPS8wT3Z5Ghi1+1kPjKy46EaQ4NZD7AL/zpIfHXWBep
    DwvziXD7uU619sZYvTAwBg/VRWncWkC4ExxkZuGkZ9LQ+xBHTfdpiaiN9T9Bpfs=
    =rZyl
    -----END PGP PUBLIC KEY BLOCK-----
    """
}
