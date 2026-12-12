//
//  SSHKeyGenerator.swift
//  passKit
//

import CryptoKit
import Foundation

/// Generates an Ed25519 SSH key pair on the device, so the private key never has to be copied onto the phone.
///
/// The private key is written in the unencrypted OpenSSH format (`openssh-key-v1`), byte for byte the way
/// `ssh-keygen -t ed25519 -N ""` writes it, so libssh2 can read it from memory.
public enum SSHKeyGenerator {
    /// Keychain key holding the public key line (`ssh-ed25519 AAAA… comment`) of a generated key. Not secret.
    public static let publicKeyKeychainKey = "sshPublicKey"

    private static let keyType = "ssh-ed25519"
    private static let authMagic = "openssh-key-v1"
    private static let beginMarker = "-----BEGIN OPENSSH PRIVATE KEY-----"
    private static let endMarker = "-----END OPENSSH PRIVATE KEY-----"

    public struct KeyPair {
        /// Private key in OpenSSH PEM form, ending with a newline.
        public let privateKey: String
        /// Public key line for `authorized_keys`.
        public let publicKey: String
    }

    public enum ParseError: Error, Equatable {
        case notOpenSSHFormat
        case encrypted
        case unsupported(String)
        case malformed
    }

    /// Default comment, e.g. `pass-iphone-20261211`.
    public static func defaultComment(date: Date = Date()) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(identifier: "UTC")
        formatter.dateFormat = "yyyyMMdd"
        return "pass-iphone-" + formatter.string(from: date)
    }

    public static func generate(comment: String = defaultComment()) -> KeyPair {
        var checkInt: UInt32 = 0
        withUnsafeMutableBytes(of: &checkInt) { buffer in
            _ = SecRandomCopyBytes(kSecRandomDefault, buffer.count, buffer.baseAddress!)
        }
        return encode(privateKey: Curve25519.Signing.PrivateKey(), comment: comment, checkInt: checkInt)
    }

    /// Encodes the given key. Exposed for deterministic tests.
    public static func encode(privateKey: Curve25519.Signing.PrivateKey, comment: String, checkInt: UInt32) -> KeyPair {
        let publicKey = privateKey.publicKey.rawRepresentation
        let publicBlob = publicKeyBlob(publicKey)

        var privateSection = Data()
        privateSection.appendUInt32(checkInt)
        privateSection.appendUInt32(checkInt)
        privateSection.appendSSHString(Data(keyType.utf8))
        privateSection.appendSSHString(publicKey)
        // OpenSSH stores the 32-byte seed followed by the 32-byte public key.
        privateSection.appendSSHString(privateKey.rawRepresentation + publicKey)
        privateSection.appendSSHString(Data(comment.utf8))
        // Pad to the cipher block size ("none" uses 8) with 1, 2, 3, …
        var padByte: UInt8 = 1
        while privateSection.count % 8 != 0 {
            privateSection.append(padByte)
            padByte += 1
        }

        var blob = Data(authMagic.utf8)
        blob.append(0)
        blob.appendSSHString(Data("none".utf8)) // cipher
        blob.appendSSHString(Data("none".utf8)) // kdf
        blob.appendSSHString(Data()) // kdf options
        blob.appendUInt32(1) // number of keys
        blob.appendSSHString(publicBlob)
        blob.appendSSHString(privateSection)

        let base64 = blob.base64EncodedString()
        var lines = [beginMarker]
        var index = base64.startIndex
        while index < base64.endIndex {
            let end = base64.index(index, offsetBy: 70, limitedBy: base64.endIndex) ?? base64.endIndex
            lines.append(String(base64[index ..< end]))
            index = end
        }
        lines.append(endMarker)
        let pem = lines.joined(separator: "\n") + "\n"

        let line = "\(keyType) \(publicBlob.base64EncodedString()) \(comment)"
        return KeyPair(privateKey: pem, publicKey: line)
    }

    /// Reads an unencrypted OpenSSH Ed25519 private key back. Used to check what was stored.
    public static func parse(privateKey pem: String) throws -> (key: Curve25519.Signing.PrivateKey, comment: String) {
        let body = pem
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        guard body.first == beginMarker, body.last == endMarker,
              let data = Data(base64Encoded: body.dropFirst().dropLast().joined()) else {
            throw ParseError.notOpenSSHFormat
        }
        var reader = SSHReader(data: data)
        guard try reader.readBytes(authMagic.utf8.count + 1) == Data(authMagic.utf8) + Data([0]) else {
            throw ParseError.notOpenSSHFormat
        }
        let cipher = try reader.readString()
        let kdf = try reader.readString()
        _ = try reader.readString()
        guard cipher == Data("none".utf8), kdf == Data("none".utf8) else {
            throw ParseError.encrypted
        }
        guard try reader.readUInt32() == 1 else {
            throw ParseError.unsupported("more than one key")
        }
        let publicBlob = try reader.readString()
        var section = SSHReader(data: try reader.readString())
        guard try section.readUInt32() == section.readUInt32() else {
            throw ParseError.malformed
        }
        let type = String(decoding: try section.readString(), as: UTF8.self)
        guard type == keyType else {
            throw ParseError.unsupported(type)
        }
        let publicKey = try section.readString()
        let secret = try section.readString()
        let comment = String(decoding: try section.readString(), as: UTF8.self)
        guard secret.count == 64, secret.suffix(32) == publicKey, publicBlob == publicKeyBlob(publicKey) else {
            throw ParseError.malformed
        }
        let key = try Curve25519.Signing.PrivateKey(rawRepresentation: secret.prefix(32))
        guard key.publicKey.rawRepresentation == publicKey else {
            throw ParseError.malformed
        }
        return (key, comment)
    }

    /// Whether `pem` is a private key that is used without a passphrase: an OpenSSH key with cipher
    /// `none` (as generated on this device), or a PEM or PKCS#8 key without encryption. Anything else,
    /// including text that is no key, may need one.
    public static func isUnencrypted(privateKey pem: String) -> Bool {
        let lines = pem
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        guard let first = lines.first else {
            return false
        }
        switch first {
        case beginMarker:
            guard lines.last == endMarker, let data = Data(base64Encoded: lines.dropFirst().dropLast().joined()) else {
                return false
            }
            var reader = SSHReader(data: data)
            guard (try? reader.readBytes(authMagic.utf8.count + 1)) == Data(authMagic.utf8) + Data([0]),
                  let cipher = try? reader.readString() else {
                return false
            }
            return cipher == Data("none".utf8)
        case "-----BEGIN DSA PRIVATE KEY-----", "-----BEGIN EC PRIVATE KEY-----", "-----BEGIN RSA PRIVATE KEY-----":
            return !lines.contains { $0.hasPrefix("Proc-Type:") && $0.contains("ENCRYPTED") }
        case "-----BEGIN PRIVATE KEY-----":
            return true
        default:
            return false
        }
    }

    /// The public key line (`ssh-ed25519 AAAA… comment`) of an unencrypted OpenSSH Ed25519 private key.
    public static func publicKeyLine(fromPrivateKey pem: String) throws -> String {
        let (key, comment) = try parse(privateKey: pem)
        let line = "\(keyType) \(publicKeyBlob(key.publicKey.rawRepresentation).base64EncodedString())"
        return comment.isEmpty ? line : "\(line) \(comment)"
    }

    /// What a public key line says about its key, with the fingerprint as `ssh-keygen -l` prints it.
    public struct PublicKeyInfo: Equatable {
        /// For example `ED25519` or `RSA`.
        public let type: String
        /// `SHA256:` and the unpadded base64 of the key blob's SHA-256.
        public let fingerprint: String
        public let comment: String
    }

    public static func info(ofPublicKeyLine line: String) -> PublicKeyInfo? {
        let parts = line.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: " ", maxSplits: 2).map(String.init)
        guard parts.count >= 2, let blob = Data(base64Encoded: parts[1]) else {
            return nil
        }
        let digest = Data(SHA256.hash(data: blob)).base64EncodedString().replacingOccurrences(of: "=", with: "")
        let type = parts[0].hasPrefix("ssh-") ? String(parts[0].dropFirst(4)) : parts[0]
        return PublicKeyInfo(type: type.uppercased(), fingerprint: "SHA256:\(digest)", comment: parts.count > 2 ? parts[2] : "")
    }

    private static func publicKeyBlob(_ publicKey: Data) -> Data {
        var blob = Data()
        blob.appendSSHString(Data(keyType.utf8))
        blob.appendSSHString(publicKey)
        return blob
    }
}

private struct SSHReader {
    let data: Data
    var offset = 0

    init(data: Data) {
        self.data = Data(data)
    }

    mutating func readBytes(_ count: Int) throws -> Data {
        guard count >= 0, offset + count <= data.count else {
            throw SSHKeyGenerator.ParseError.malformed
        }
        defer { offset += count }
        return data.subdata(in: offset ..< offset + count)
    }

    mutating func readUInt32() throws -> UInt32 {
        try readBytes(4).reduce(0) { $0 << 8 | UInt32($1) }
    }

    mutating func readString() throws -> Data {
        try readBytes(Int(readUInt32()))
    }
}

private extension Data {
    mutating func appendUInt32(_ value: UInt32) {
        append(contentsOf: [UInt8(value >> 24 & 0xFF), UInt8(value >> 16 & 0xFF), UInt8(value >> 8 & 0xFF), UInt8(value & 0xFF)])
    }

    mutating func appendSSHString(_ value: Data) {
        appendUInt32(UInt32(value.count))
        append(value)
    }
}
