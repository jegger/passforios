//
//  StorePublicKeys.swift
//  passKit
//
//  Reads the public keys gopass exports into a store's `.public-keys/` directory and matches them
//  against the store's `.gpg-id`, so the user can review them before importing.
//

import Foundation

public enum StorePublicKeys {
    public static let directoryName = ".public-keys"

    /// One key found in `.public-keys/`.
    public struct Candidate: Equatable {
        public let fileName: String
        public let armoredKey: String
        /// Primary-key fingerprint, upper-case hex without spaces.
        public let fingerprint: String
        public let userIDs: [String]
        /// The `.gpg-id` entries this key satisfies. Empty means the key is not a recipient of the store.
        public let matchedRecipients: [String]

        public var isListedInGPGID: Bool {
            !matchedRecipients.isEmpty
        }

        public var formattedFingerprint: String {
            StorePublicKeys.format(fingerprint: fingerprint)
        }
    }

    public struct Report: Equatable {
        public let candidates: [Candidate]
        /// `.gpg-id` entries no key in `.public-keys/` matches.
        public let missingRecipients: [String]
        /// Files that could not be read as exactly one public key.
        public let unreadableFiles: [String]

        /// The keys that are recipients of the store; only these are imported by default.
        public var listedKeys: [Candidate] {
            candidates.filter(\.isListedInGPGID)
        }

        /// Keys present in `.public-keys/` that `.gpg-id` does not name.
        public var unlistedKeys: [Candidate] {
            candidates.filter { !$0.isListedInGPGID }
        }

        /// The listed keys as one text, ready for the public key store.
        public var armoredKeysToImport: String {
            listedKeys.map { $0.armoredKey.trimmingCharacters(in: .whitespacesAndNewlines) }.joined(separator: "\n") + "\n"
        }
    }

    public enum ReadError: Error, Equatable {
        case noPublicKeysDirectory
        case noGPGIDFile
    }

    /// Whether the store at `storeURL` has a `.public-keys/` directory with at least one file.
    public static func isAvailable(in storeURL: URL) -> Bool {
        let directory = storeURL.appendingPathComponent(directoryName)
        let files = (try? FileManager.default.contentsOfDirectory(atPath: directory.path)) ?? []
        return files.contains { !$0.hasPrefix(".") }
    }

    /// Reads `.public-keys/` and the root `.gpg-id` of the store at `storeURL`.
    public static func read(storeURL: URL) throws -> Report {
        let directory = storeURL.appendingPathComponent(directoryName)
        var isDirectory: ObjCBool = false
        guard FileManager.default.fileExists(atPath: directory.path, isDirectory: &isDirectory), isDirectory.boolValue else {
            throw ReadError.noPublicKeysDirectory
        }
        guard let gpgID = try? String(contentsOf: storeURL.appendingPathComponent(".gpg-id"), encoding: .utf8) else {
            throw ReadError.noGPGIDFile
        }
        let names = try FileManager.default.contentsOfDirectory(atPath: directory.path)
            .filter { !$0.hasPrefix(".") }
            .sorted()
        let files = names.map { name in
            (name: name, content: (try? String(contentsOf: directory.appendingPathComponent(name), encoding: .ascii)) ?? "")
        }
        return analyze(files: files, gpgIDFileContent: gpgID)
    }

    /// Matches the key files against the `.gpg-id` content. Separate from `read` for testing.
    public static func analyze(files: [(name: String, content: String)], gpgIDFileContent: String) -> Report {
        let recipients = GPGRecipients.parse(gpgIDFileContent: gpgIDFileContent)
        var candidates: [Candidate] = []
        var unreadable: [String] = []

        for file in files {
            guard let keys = try? GPGRecipients.publicKeys(fromArmored: file.content), keys.count == 1, let key = keys.first else {
                unreadable.append(file.name)
                continue
            }
            let fingerprint = key.fingerprint.description.uppercased().replacingOccurrences(of: " ", with: "")
            if candidates.contains(where: { $0.fingerprint == fingerprint }) {
                continue
            }
            candidates.append(
                Candidate(
                    fileName: file.name,
                    armoredKey: file.content,
                    fingerprint: fingerprint,
                    userIDs: key.users.map(\.userID),
                    matchedRecipients: recipients.filter { GPGRecipients.matches(key, $0) }
                )
            )
        }

        let missing = recipients.filter { recipient in
            !candidates.contains { $0.matchedRecipients.contains(recipient) }
        }
        return Report(candidates: candidates, missingRecipients: missing, unreadableFiles: unreadable)
    }

    /// `E8EE595D…` as `E8EE 595D A714 1710 1F52  D675 49FE 749C 8D8B 5FFF`, the way gpg prints it.
    public static func format(fingerprint: String) -> String {
        let hex = Array(fingerprint.uppercased().replacingOccurrences(of: " ", with: ""))
        var groups: [String] = []
        var index = 0
        while index < hex.count {
            groups.append(String(hex[index ..< min(index + 4, hex.count)]))
            index += 4
        }
        guard groups.count == 10 else {
            return groups.joined(separator: " ")
        }
        return groups[0 ..< 5].joined(separator: " ") + "  " + groups[5 ..< 10].joined(separator: " ")
    }
}
