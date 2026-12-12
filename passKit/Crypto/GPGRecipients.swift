//
//  GPGRecipients.swift
//  passKit
//
//  Resolves the recipients a `.gpg-id` file names to the public keys the app holds, matched the way
//  `gpg --recipient` matches them. Inspired by mobilesec (github.com/RobinBoers/mobilesec, 601b4e1).
//

import Foundation
import ObjectivePGP

public enum GPGRecipients {
    /// The recipients listed in a `.gpg-id` file: one per line, blank lines and `#` comments ignored.
    public static func parse(gpgIDFileContent text: String) -> [String] {
        text.splitByNewline()
            .map(\.trimmed)
            .filter { !$0.isEmpty && !$0.hasPrefix("#") }
    }

    /// The primary-key fingerprints (upper case hex) of the keys the recipients name, in order and
    /// without duplicates. Throws `pgpPublicKeyNotFound` for the first recipient no key matches, so
    /// that a recipient is never dropped silently.
    public static func fingerprints(for recipients: [String], inArmoredKeys armoredKeys: String) throws -> [String] {
        let keys = try publicKeys(fromArmored: armoredKeys)
        var result: [String] = []
        for recipient in recipients {
            guard let key = keys.first(where: { matches($0, recipient) }) else {
                throw AppError.pgpPublicKeyNotFound(keyID: recipient)
            }
            let fingerprint = key.fingerprint.description.uppercased()
            if !result.contains(fingerprint) {
                result.append(fingerprint)
            }
        }
        return result
    }

    static func publicKeys(fromArmored armoredKeys: String) throws -> [PartialKey] {
        guard let data = armoredKeys.data(using: .ascii) else {
            throw AppError.keyImport
        }
        let keys = try catchingObjectiveCException(orThrow: .keyImport) { try ObjectivePGP.readKeys(from: data) }
        return keys.compactMap(\.publicKey)
    }

    /// A hexadecimal key ID or fingerprint (optionally `0x`-prefixed or `!`-suffixed) matches the key or
    /// any of its subkeys, `=` asks for an exact user ID, and anything else (such as an email address)
    /// matches part of a user ID, ignoring case.
    static func matches(_ key: PartialKey, _ recipient: String) -> Bool {
        var spec = recipient.trimmed
        if spec.hasSuffix("!") {
            spec.removeLast()
        }
        if spec.lowercased().hasPrefix("0x") {
            spec.removeFirst(2)
        }
        let compact = spec.replacingOccurrences(of: " ", with: "")
        if [8, 16, 40].contains(compact.count), compact.allSatisfy(\.isHexDigit) {
            let fingerprints = [key.fingerprint] + key.subKeys.map(\.fingerprint)
            return fingerprints.contains { $0.description.uppercased().hasSuffix(compact.uppercased()) }
        }
        if spec.hasPrefix("=") {
            return key.users.contains { $0.userID == String(spec.dropFirst()) }
        }
        return key.users.contains { $0.userID.localizedCaseInsensitiveContains(spec) }
    }

    /// Checks that `message` carries exactly one public-key encrypted session key per recipient (to the
    /// recipient's primary key or one of its subkeys) and no other, so that no recipient is dropped silently.
    public static func verifySessionKeyPackets(in message: Data, recipientFingerprints: [String], armoredKeys: String) throws {
        guard let binary = createPGPMessage(from: message)?.getBinary() else {
            throw AppError.encryptionRecipients(message: "The encrypted message cannot be read.")
        }
        let packetKeyIDs = try OpenPGPKeyPackets.sessionKeyPackets(in: binary).map(\.keyIDHex)
        let keys = try publicKeys(fromArmored: armoredKeys)
        var unclaimed = packetKeyIDs
        for fingerprint in recipientFingerprints {
            guard let key = keys.first(where: { $0.fingerprint.description.uppercased() == fingerprint.uppercased() }) else {
                throw AppError.pgpPublicKeyNotFound(keyID: fingerprint)
            }
            let keyIDs = Set(([key.fingerprint] + key.subKeys.map(\.fingerprint)).map { String($0.description.uppercased().suffix(16)) })
            let matching = unclaimed.indices.filter { keyIDs.contains(unclaimed[$0]) }
            guard matching.count == 1 else {
                throw AppError.encryptionRecipients(
                    message: "The password would be encrypted \(matching.count) times to key \(fingerprint) instead of once (key packets: \(packetKeyIDs.joined(separator: ", "))). It was not saved."
                )
            }
            unclaimed.remove(at: matching[0])
        }
        guard unclaimed.isEmpty else {
            throw AppError.encryptionRecipients(
                message: "The password would be encrypted to keys not in .gpg-id (\(unclaimed.joined(separator: ", "))). It was not saved."
            )
        }
    }
}
