//
//  GPGMultiRecipientTest.swift
//  passKitTests
//
//  Encryption to every key of a .gpg-id, and picking a hardware token's key packet out of such a message.
//

import Gopenpgp
import SwiftyUserDefaults
import XCTest

@testable import passKit

final class GPGMultiRecipientTest: XCTestCase {
    private let testData = Data("Hello multi-recipient world!".utf8)
    private let rsa2048Fingerprint = "4712286271220DB299883EA7062E678DA1024DAE"
    private let rsa4096Fingerprint = "787EAE1A5FA3E749AA34CC6AA0645EBED862027E"

    override func setUp() {
        super.setUp()
        UserDefaults().removePersistentDomain(forName: "SharedDefaultsForGPGMultiRecipientTest")
        passKit.Defaults = DefaultsAdapter(defaults: UserDefaults(suiteName: "SharedDefaultsForGPGMultiRecipientTest")!, keyStore: DefaultsKeys())
    }

    override func tearDown() {
        UserDefaults().removePersistentDomain(forName: "SharedDefaultsForGPGMultiRecipientTest")
        super.tearDown()
    }

    // MARK: - Helpers

    private func agent(publicKeys: String, privateKeys: String = "") throws -> PGPAgent {
        let keychain = DictBasedKeychain()
        try KeyFileManager(keyType: PGPKey.PUBLIC, keyPath: "", keyHandler: keychain.add).importKey(from: publicKeys)
        try KeyFileManager(keyType: PGPKey.PRIVATE, keyPath: "", keyHandler: keychain.add).importKey(from: privateKeys)
        let agent = PGPAgent(keyStore: keychain)
        try agent.initKeys()
        return agent
    }

    private func binary(_ encrypted: Data) throws -> Data {
        try XCTUnwrap(createPGPMessage(from: encrypted)?.getBinary())
    }

    /// Both public keys in one armored block, as `gpg --export --armor KEY1 KEY2` writes them.
    private func combinedArmoredBlock() throws -> String {
        var error: NSError?
        let first = try XCTUnwrap(ArmorUnarmor(PGP_RSA2048_PUBLIC_KEY, &error))
        let second = try XCTUnwrap(ArmorUnarmor(PGP_RSA4096_PUBLIC_KEY, &error))
        let armored = ArmorArmorWithType(first + second, "PGP PUBLIC KEY BLOCK", &error)
        XCTAssertNil(error)
        return armored
    }

    // MARK: - .gpg-id parsing and recipient resolution

    func testParseGPGIDFile() {
        let content = "# team keys\n\(rsa2048Fingerprint)\n\n  0x\(rsa4096Fingerprint)  \n"
        XCTAssertEqual(GPGRecipients.parse(gpgIDFileContent: content), [rsa2048Fingerprint, "0x\(rsa4096Fingerprint)"])
    }

    func testResolveRecipientsByFingerprintKeyIDAndShortID() throws {
        let keys = PGP_RSA2048_PUBLIC_KEY | PGP_RSA4096_PUBLIC_KEY
        XCTAssertEqual(
            try GPGRecipients.fingerprints(for: [rsa2048Fingerprint, "0xA0645EBED862027E"], inArmoredKeys: keys),
            [rsa2048Fingerprint, rsa4096Fingerprint]
        )
        XCTAssertEqual(try GPGRecipients.fingerprints(for: ["a1024dae", "D862027E!"], inArmoredKeys: keys), [rsa2048Fingerprint, rsa4096Fingerprint])
        // Duplicates collapse.
        XCTAssertEqual(try GPGRecipients.fingerprints(for: ["a1024dae", rsa2048Fingerprint], inArmoredKeys: keys), [rsa2048Fingerprint])
    }

    func testResolveRecipientMissingKeyThrows() {
        let keys = PGP_RSA2048_PUBLIC_KEY | PGP_RSA4096_PUBLIC_KEY
        XCTAssertThrowsError(try GPGRecipients.fingerprints(for: [rsa2048Fingerprint, "DEADBEEFDEADBEEF"], inArmoredKeys: keys)) {
            XCTAssertEqual($0 as? AppError, AppError.pgpPublicKeyNotFound(keyID: "DEADBEEFDEADBEEF"))
        }
    }

    // MARK: - Encryption to several recipients

    func testEncryptToAllRecipientsProducesOnePacketEach() throws {
        for armored in [true, false] {
            passKit.Defaults.encryptInArmored = armored
            let encryptor = try agent(publicKeys: PGP_RSA2048_PUBLIC_KEY | PGP_RSA4096_PUBLIC_KEY)
            let encrypted = try encryptor.encrypt(plainData: testData, recipients: [rsa2048Fingerprint, rsa4096Fingerprint])

            let packets = try OpenPGPKeyPackets.sessionKeyPackets(in: binary(encrypted))
            XCTAssertEqual(packets.count, 2)
            XCTAssertNotEqual(packets[0].keyID, packets[1].keyID)
            XCTAssertTrue(packets.allSatisfy(\.isRSA))

            // Each key alone can decrypt it.
            let onlyRSA2048 = try agent(publicKeys: PGP_RSA2048_PUBLIC_KEY, privateKeys: PGP_RSA2048_PRIVATE_KEY)
            XCTAssertEqual(try onlyRSA2048.decrypt(encryptedData: encrypted, keyID: RSA2048.fingerprint) { _ in "passforios" }, testData)
            let onlyRSA4096 = try agent(publicKeys: PGP_RSA4096_PUBLIC_KEY, privateKeys: PGP_RSA4096_PRIVATE_KEY)
            XCTAssertEqual(try onlyRSA4096.decrypt(encryptedData: encrypted, keyID: RSA4096.fingerprint) { _ in "passforios" }, testData)
        }
    }

    func testEncryptRefusesWhenARecipientKeyIsMissing() throws {
        let encryptor = try agent(publicKeys: PGP_RSA2048_PUBLIC_KEY)
        XCTAssertThrowsError(try encryptor.encrypt(plainData: testData, recipients: [rsa2048Fingerprint, rsa4096Fingerprint])) {
            XCTAssertEqual($0 as? AppError, AppError.pgpPublicKeyNotFound(keyID: self.rsa4096Fingerprint))
        }
    }

    func testKeysFromOneCombinedArmoredBlock() throws {
        let combined = try combinedArmoredBlock()
        let encryptor = try agent(publicKeys: combined)
        XCTAssertEqual(try encryptor.getKeyID().sorted(), [rsa2048Fingerprint, rsa4096Fingerprint].sorted())

        let encrypted = try encryptor.encrypt(plainData: testData, recipients: [rsa2048Fingerprint, rsa4096Fingerprint])
        XCTAssertEqual(try OpenPGPKeyPackets.sessionKeyPackets(in: binary(encrypted)).count, 2)
    }

    func testSingleRecipientKeepsLegacyFallbackToOnlyKey() throws {
        let encryptor = try agent(publicKeys: PGP_RSA2048_PUBLIC_KEY, privateKeys: PGP_RSA2048_PRIVATE_KEY)
        let encrypted = try encryptor.encrypt(plainData: testData, recipients: ["someone@example.com"])
        XCTAssertEqual(try OpenPGPKeyPackets.sessionKeyPackets(in: binary(encrypted)).count, 1)
        XCTAssertEqual(try encryptor.decrypt(encryptedData: encrypted, keyID: RSA2048.fingerprint) { _ in "passforios" }, testData)
    }

    // MARK: - Choosing the tapped token's key packet

    func testPicksThePacketOfTheCardsKey() throws {
        let encryptor = try agent(publicKeys: PGP_RSA2048_PUBLIC_KEY | PGP_RSA4096_PUBLIC_KEY)
        let encrypted = try encryptor.encrypt(plainData: testData, recipients: [rsa2048Fingerprint, rsa4096Fingerprint])
        let packets = try OpenPGPKeyPackets.sessionKeyPackets(in: binary(encrypted))

        for packet in packets {
            // Only the last 8 bytes of a v4 fingerprint (the key ID) identify the packet.
            let fingerprint = Data(repeating: 0xAB, count: 12) + packet.keyID
            let card = ApplicationRelatedData(isCommandChaining: true, decryptionAlgorithm: .rsa, decryptionKeyBits: 4096, decryptionKeyFingerprint: fingerprint)
            let mpi = try OpenPGPCard.encryptedSessionKey(in: encrypted, for: card)
            XCTAssertEqual(mpi.count, 512, "padded to the modulus size")
            XCTAssertEqual(mpi.suffix(packet.encryptedMPI1.count), packet.encryptedMPI1)
        }
    }

    func testCardKeyNotAmongRecipientsGivesClearError() throws {
        let encryptor = try agent(publicKeys: PGP_RSA2048_PUBLIC_KEY | PGP_RSA4096_PUBLIC_KEY)
        let encrypted = try encryptor.encrypt(plainData: testData, recipients: [rsa2048Fingerprint, rsa4096Fingerprint])
        let card = ApplicationRelatedData(isCommandChaining: true, decryptionAlgorithm: .rsa, decryptionKeyBits: 4096, decryptionKeyFingerprint: Data(repeating: 0x11, count: 20))
        XCTAssertThrowsError(try OpenPGPCard.encryptedSessionKey(in: encrypted, for: card)) { error in
            XCTAssertTrue(error.localizedDescription.contains("1111111111111111"), error.localizedDescription)
            XCTAssertTrue(error.localizedDescription.contains("not a recipient"), error.localizedDescription)
        }
    }

    func testWithoutCardFingerprintOnlyASingleRecipientIsAccepted() throws {
        let card = ApplicationRelatedData(isCommandChaining: false, decryptionAlgorithm: .rsa)
        let single = try agent(publicKeys: PGP_RSA2048_PUBLIC_KEY).encrypt(plainData: testData, recipients: [rsa2048Fingerprint])
        XCTAssertNoThrow(try OpenPGPCard.encryptedSessionKey(in: single, for: card))

        let multi = try agent(publicKeys: PGP_RSA2048_PUBLIC_KEY | PGP_RSA4096_PUBLIC_KEY).encrypt(plainData: testData, recipients: [rsa2048Fingerprint, rsa4096Fingerprint])
        XCTAssertThrowsError(try OpenPGPCard.encryptedSessionKey(in: multi, for: card))
    }

    /// The application related data (DO 6E) of a Token2 PIN+ R3.4 with RSA 4096 keys generated on the card.
    func testParsesToken2ApplicationRelatedData() throws {
        let hex = "6e81fc4f10d27600012401030400119550907500005f520800730000c00509007f660802020800020208007f74038101207381cbc00a7e000800080000fe0000c106011000001103c206011000001103c306011000001103c407007f7f7f030003c53cf9a4dda6c90dc3251bb822149e1b918d93c351c0944a2b95cd30a188d5c453254e2a33f2fce6e54f3f738611a14d77b89c09224d6e79340405c746a8c63c000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000cd0c6b1c68636b1c68636b1c6863de06010102010301d6020020d7020120d8020020"
        let data = try XCTUnwrap(Data(hexString: hex))
        let card = try OpenPGPCard.parseApplicationRelatedData(data)
        XCTAssertTrue(card.isCommandChaining)
        XCTAssertEqual(card.decryptionAlgorithm, .rsa)
        XCTAssertEqual(card.decryptionKeyBits, 4096)
        XCTAssertEqual(card.decryptionKeyFingerprint, Data(hexString: "944a2b95cd30a188d5c453254e2a33f2fce6e54f"))
    }

    func testDecipherAPDUsForRSA4096() {
        let mpi = Data(repeating: 0x42, count: 512)
        let chained = YubiKeyAPDU.decipherChained(data: mpi)
        XCTAssertEqual(chained.count, 3) // 513 bytes (padding indicator + MPI) in chunks of 254
        let extended = YubiKeyAPDU.decipherExtended(data: mpi)
        XCTAssertEqual(extended.count, 1)
    }
}

private extension Data {
    init?(hexString: String) {
        var data = Data()
        var index = hexString.startIndex
        while index < hexString.endIndex {
            let next = hexString.index(index, offsetBy: 2)
            guard let byte = UInt8(hexString[index ..< next], radix: 16) else {
                return nil
            }
            data.append(byte)
            index = next
        }
        self = data
    }
}
