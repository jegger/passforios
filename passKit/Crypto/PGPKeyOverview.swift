//
//  PGPKeyOverview.swift
//  passKit
//
//  Which of the store's recipients (.gpg-id) have a public key on this device, and which keys on this
//  device are not recipients. Shown in the PGP key settings.
//

import Foundation

public struct PGPKeyOverview: Equatable {
    public struct Key: Equatable {
        /// Primary-key fingerprint, upper case hex.
        public let fingerprint: String
        public let userIDs: [String]

        public var longKeyID: String {
            String(fingerprint.suffix(16))
        }

        public var formattedLongKeyID: String {
            StorePublicKeys.format(fingerprint: longKeyID)
        }

        public var formattedFingerprint: String {
            StorePublicKeys.format(fingerprint: fingerprint)
        }
    }

    /// One line of `.gpg-id` and the public key it names, if that key is on this device.
    public struct Recipient: Equatable {
        public let entry: String
        public let key: Key?
    }

    /// Nil when the store has no `.gpg-id`.
    public let recipients: [Recipient]?
    /// Public keys on this device that no `.gpg-id` line names.
    public let otherKeys: [Key]
    public let keyCount: Int

    public var missingRecipients: [Recipient] {
        (recipients ?? []).filter { $0.key == nil }
    }

    public static func make(armoredPublicKeys: String?, gpgIDFileContent: String?) -> Self {
        let armored = armoredPublicKeys?.trimmed ?? ""
        let partialKeys = armored.isEmpty ? [] : (try? GPGRecipients.publicKeys(fromArmored: armored)) ?? []
        let keys = partialKeys.map { Key(fingerprint: $0.fingerprint.description.uppercased(), userIDs: $0.users.map(\.userID)) }
        var named = Set<String>()
        let recipients = gpgIDFileContent.map(GPGRecipients.parse)?.map { entry -> Recipient in
            guard let index = partialKeys.firstIndex(where: { GPGRecipients.matches($0, entry) }) else {
                return Recipient(entry: entry, key: nil)
            }
            named.insert(keys[index].fingerprint)
            return Recipient(entry: entry, key: keys[index])
        }
        return Self(recipients: recipients, otherKeys: keys.filter { !named.contains($0.fingerprint) }, keyCount: keys.count)
    }

    /// The overview for the store at `storeURL`, from its root `.gpg-id`.
    public static func make(armoredPublicKeys: String?, storeURL: URL) -> Self {
        let gpgID = try? String(contentsOf: storeURL.appendingPathComponent(".gpg-id"), encoding: .utf8)
        return make(armoredPublicKeys: armoredPublicKeys, gpgIDFileContent: gpgID)
    }
}
