//
//  PGPKeyOverviewTest.swift
//  passKitTests
//

import XCTest

@testable import passKit

final class PGPKeyOverviewTest: XCTestCase {
    private let bothKeys = PGP_RSA2048_PUBLIC_KEY + "\n" + PGP_RSA4096_PUBLIC_KEY

    private func fingerprint(_ armored: String) throws -> String {
        try XCTUnwrap(GPGRecipients.publicKeys(fromArmored: armored).first).fingerprint.description.uppercased()
    }

    func testEveryRecipientHasItsKey() throws {
        let rsa2048 = try fingerprint(PGP_RSA2048_PUBLIC_KEY)
        let rsa4096 = try fingerprint(PGP_RSA4096_PUBLIC_KEY)
        let gpgID = "0x\(rsa2048.suffix(16))\n0x\(rsa4096.suffix(16))\n"
        let overview = PGPKeyOverview.make(armoredPublicKeys: bothKeys, gpgIDFileContent: gpgID)

        XCTAssertEqual(overview.recipients?.map(\.key?.fingerprint), [rsa2048, rsa4096])
        XCTAssertEqual(overview.recipients?.map(\.entry), ["0x\(rsa2048.suffix(16))", "0x\(rsa4096.suffix(16))"])
        XCTAssertTrue(overview.missingRecipients.isEmpty)
        XCTAssertTrue(overview.otherKeys.isEmpty)
        XCTAssertEqual(overview.keyCount, 2)
        XCTAssertEqual(overview.recipients?.first?.key?.longKeyID, String(rsa2048.suffix(16)))
    }

    func testRecipientWithoutKeyIsMissingAndUnnamedKeyIsOther() throws {
        let rsa2048 = try fingerprint(PGP_RSA2048_PUBLIC_KEY)
        let rsa4096 = try fingerprint(PGP_RSA4096_PUBLIC_KEY)
        let gpgID = "# team\n0x\(rsa4096.suffix(16))\n0x0123456789ABCDEF\n"
        let overview = PGPKeyOverview.make(armoredPublicKeys: bothKeys, gpgIDFileContent: gpgID)

        XCTAssertEqual(overview.recipients?.count, 2)
        XCTAssertEqual(overview.missingRecipients.map(\.entry), ["0x0123456789ABCDEF"])
        XCTAssertEqual(overview.otherKeys.map(\.fingerprint), [rsa2048])
    }

    func testNoKeysAndNoGPGID() {
        let overview = PGPKeyOverview.make(armoredPublicKeys: nil, gpgIDFileContent: nil)
        XCTAssertNil(overview.recipients)
        XCTAssertEqual(overview.keyCount, 0)
        XCTAssertTrue(overview.missingRecipients.isEmpty)

        let empty = PGPKeyOverview.make(armoredPublicKeys: "", gpgIDFileContent: "0xAAAAAAAAAAAAAAAA\n")
        XCTAssertEqual(empty.missingRecipients.map(\.entry), ["0xAAAAAAAAAAAAAAAA"])
    }
}
