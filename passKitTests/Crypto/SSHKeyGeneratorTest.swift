//
//  SSHKeyGeneratorTest.swift
//  passKitTests
//

import CryptoKit
import XCTest

@testable import passKit

final class SSHKeyGeneratorTest: XCTestCase {
    // Throwaway test key made with `ssh-keygen -t ed25519 -N "" -C pass-iphone-fixture`. Used nowhere else.
    private let sshKeygenPrivateKey = """
    -----BEGIN OPENSSH PRIVATE KEY-----
    b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
    QyNTUxOQAAACDEFw8n1g5ZCbKHCpHXAr5vEkqYjumW0GALQiov4a4a6AAAAJhP/HDeT/xw
    3gAAAAtzc2gtZWQyNTUxOQAAACDEFw8n1g5ZCbKHCpHXAr5vEkqYjumW0GALQiov4a4a6A
    AAAEBCYR0b9gLS+d4vOBUUvya8Wtm5gOezVVNwKg0O4OiipcQXDyfWDlkJsocKkdcCvm8S
    SpiO6ZbQYAtCKi/hrhroAAAAE3Bhc3MtaXBob25lLWZpeHR1cmUBAg==
    -----END OPENSSH PRIVATE KEY-----

    """
    private let sshKeygenPublicKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMQXDyfWDlkJsocKkdcCvm8SSpiO6ZbQYAtCKi/hrhro pass-iphone-fixture"

    func testReadsKeyWrittenBySSHKeygen() throws {
        let (key, comment) = try SSHKeyGenerator.parse(privateKey: sshKeygenPrivateKey)
        XCTAssertEqual(comment, "pass-iphone-fixture")
        let reencoded = SSHKeyGenerator.encode(privateKey: key, comment: comment, checkInt: 0x4FFC_70DE)
        XCTAssertEqual(reencoded.publicKey, sshKeygenPublicKey)
    }

    // Throwaway key made with `ssh-keygen -t ed25519 -N fixture-passphrase -C enc-fixture`. Used nowhere else.
    private let encryptedPrivateKey = """
    -----BEGIN OPENSSH PRIVATE KEY-----
    b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABDgqf+/h1
    TsT9T7N9Dw+XREAAAAGAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIAlT9TY389dOWAvH
    160w8zeMEcO+FbPgGJtNDwEsXifjAAAAkDc7+m+T/7aRDIIjjMgVr4naxww52DlPsPuF9q
    lOGvv+rED26R/HZH99bczklx7ZCX1QKHdF2CK8xT7tfmr4EGotCZ7CUgr2HVtUsQf8cfc1
    t5Yj7k2Wv7bZKEPgx4HTEVizxtRxS5g9PvNbSLbNvxSFQWJ9/sE2czvp877T8uiv0DKJj5
    IUUyr2dBQ9gWhMlA==
    -----END OPENSSH PRIVATE KEY-----

    """

    func testRecognizesKeysWithoutPassphrase() {
        XCTAssertTrue(SSHKeyGenerator.isUnencrypted(privateKey: SSHKeyGenerator.generate().privateKey))
        XCTAssertTrue(SSHKeyGenerator.isUnencrypted(privateKey: sshKeygenPrivateKey))
        XCTAssertTrue(SSHKeyGenerator.isUnencrypted(privateKey: "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----\n"))
        XCTAssertTrue(SSHKeyGenerator.isUnencrypted(privateKey: "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n"))
    }

    func testRecognizesKeysThatMayNeedAPassphrase() {
        XCTAssertFalse(SSHKeyGenerator.isUnencrypted(privateKey: encryptedPrivateKey))
        XCTAssertFalse(SSHKeyGenerator.isUnencrypted(privateKey: "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nMIIE\n-----END RSA PRIVATE KEY-----\n"))
        XCTAssertFalse(SSHKeyGenerator.isUnencrypted(privateKey: "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIE\n-----END ENCRYPTED PRIVATE KEY-----\n"))
        XCTAssertFalse(SSHKeyGenerator.isUnencrypted(privateKey: ""))
        XCTAssertFalse(SSHKeyGenerator.isUnencrypted(privateKey: "not a key"))
    }

    func testDerivesPublicKeyLineFromPrivateKey() throws {
        XCTAssertEqual(try SSHKeyGenerator.publicKeyLine(fromPrivateKey: sshKeygenPrivateKey), sshKeygenPublicKey)
    }

    func testFingerprintMatchesSSHKeygen() {
        // `ssh-keygen -lf`: 256 SHA256:hvuhEQFyn7Y8rFtpyK3sl5zuTMr70juHk7ibDNrA7oY pass-iphone-fixture (ED25519)
        XCTAssertEqual(
            SSHKeyGenerator.info(ofPublicKeyLine: sshKeygenPublicKey),
            SSHKeyGenerator.PublicKeyInfo(type: "ED25519", fingerprint: "SHA256:hvuhEQFyn7Y8rFtpyK3sl5zuTMr70juHk7ibDNrA7oY", comment: "pass-iphone-fixture")
        )
        XCTAssertNil(SSHKeyGenerator.info(ofPublicKeyLine: "not a key"))
    }

    func testEncodesExactlyLikeSSHKeygen() throws {
        let (key, comment) = try SSHKeyGenerator.parse(privateKey: sshKeygenPrivateKey)
        let reencoded = SSHKeyGenerator.encode(privateKey: key, comment: comment, checkInt: 0x4FFC_70DE)
        XCTAssertEqual(reencoded.privateKey, sshKeygenPrivateKey)
    }

    func testGeneratedKeyRoundTripsAndSigns() throws {
        let pair = SSHKeyGenerator.generate(comment: "pass-iphone-test")
        XCTAssertTrue(pair.privateKey.hasPrefix("-----BEGIN OPENSSH PRIVATE KEY-----\n"))
        XCTAssertTrue(pair.privateKey.hasSuffix("-----END OPENSSH PRIVATE KEY-----\n"))
        XCTAssertTrue(pair.privateKey.split(separator: "\n").allSatisfy { $0.count <= 70 || $0.hasPrefix("-----") })

        let (key, comment) = try SSHKeyGenerator.parse(privateKey: pair.privateKey)
        XCTAssertEqual(comment, "pass-iphone-test")

        let parts = pair.publicKey.split(separator: " ")
        XCTAssertEqual(parts.count, 3)
        XCTAssertEqual(parts[0], "ssh-ed25519")
        XCTAssertEqual(parts[2], "pass-iphone-test")
        let blob = try XCTUnwrap(Data(base64Encoded: String(parts[1])))
        XCTAssertEqual(blob.count, 4 + 11 + 4 + 32)
        XCTAssertEqual(blob.suffix(32), key.publicKey.rawRepresentation)

        let message = Data("sign me".utf8)
        let signature = try key.signature(for: message)
        let publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: blob.suffix(32))
        XCTAssertTrue(publicKey.isValidSignature(signature, for: message))
    }

    func testEachGenerationIsANewKey() {
        XCTAssertNotEqual(SSHKeyGenerator.generate().publicKey, SSHKeyGenerator.generate().publicKey)
    }

    func testDefaultComment() {
        let date = Date(timeIntervalSince1970: 1_797_033_600) // 2026-12-12 UTC
        XCTAssertEqual(SSHKeyGenerator.defaultComment(date: date), "pass-iphone-20261212")
    }

    func testRejectsEncryptedAndForeignKeys() {
        XCTAssertThrowsError(try SSHKeyGenerator.parse(privateKey: "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n"))
        let corrupted = sshKeygenPrivateKey.replacingOccurrences(of: "AAAAE3Bhc3Mt", with: "AAAAF3Bhc3Mt")
        XCTAssertThrowsError(try SSHKeyGenerator.parse(privateKey: corrupted))
    }
}
