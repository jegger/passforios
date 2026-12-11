//
//  YKFSmartCardInterfaceExtension.swift
//  pass
//
//  Created by Mingshen Sun on 12/15/24.
//  Copyright © 2024 Bob Sun. All rights reserved.
//

import CryptoTokenKit
import Gopenpgp
import YubiKit

public enum Algorithm {
    case rsa
    case others
}

public struct ApplicationRelatedData {
    public let isCommandChaining: Bool
    public let decryptionAlgorithm: Algorithm
    /// The RSA modulus size of the decryption key in bits, if it is an RSA key.
    public var decryptionKeyBits: Int?
    /// The fingerprint of the card's decryption key (DO C5, second 20 bytes); nil if the slot is empty.
    public var decryptionKeyFingerprint: Data?
}

public extension YKFSmartCardInterface {
    func selectOpenPGPApplication() async throws {
        try await selectApplication(YubiKeyAPDU.selectOpenPGPApplication())
    }

    func verify(password: String) async throws {
        try await executeCommand(YubiKeyAPDU.verify(password: password))
    }

    func getApplicationRelatedData() async throws -> ApplicationRelatedData {
        let data = try await executeCommand(YubiKeyAPDU.getApplicationRelatedData())
        return try OpenPGPCard.parseApplicationRelatedData(data)
    }

    func decipher(ciphertext: Data) async throws -> Data {
        let applicationRelatedData = try await getApplicationRelatedData()
        guard applicationRelatedData.decryptionAlgorithm == .rsa else {
            throw AppError.yubiKey(.decipher(message: "Encryption key algorithm is not supported. Supported algorithm: RSA."))
        }
        let encryptedSessionKey = try OpenPGPCard.encryptedSessionKey(in: ciphertext, for: applicationRelatedData)

        let apdus = applicationRelatedData.isCommandChaining
            ? YubiKeyAPDU.decipherChained(data: encryptedSessionKey)
            : YubiKeyAPDU.decipherExtended(data: encryptedSessionKey)

        for (idx, apdu) in apdus.enumerated() {
            let data = try await executeCommand(apdu)
            // the last response must have the data
            if idx == apdus.endIndex - 1 {
                return data
            }
        }

        throw AppError.yubiKey(.verify(message: "Failed to execute decipher."))
    }
}

public enum OpenPGPCard {
    public static func parseApplicationRelatedData(_ data: Data) throws -> ApplicationRelatedData {
        var isCommandChaining = false
        var algorithm = Algorithm.others
        var decryptionKeyBits: Int?
        var decryptionKeyFingerprint: Data?
        guard let outer = TKBERTLVRecord.sequenceOfRecords(from: data)?.first,
              let records = TKBERTLVRecord.sequenceOfRecords(from: outer.value) else {
            throw AppError.yubiKey(.other(message: "Failed to read the application related data."))
        }
        for record in records {
            if record.tag == 0x5F52 { // 0x5f52: Historical Bytes
                let historical = record.value
                guard historical.count >= 4, historical[historical.startIndex] == 0 else {
                    continue
                }
                let dos = historical[(historical.startIndex + 1) ..< (historical.endIndex - 3)]
                for record2 in TKCompactTLVRecord.sequenceOfRecords(from: dos) ?? [] where record2.tag == 7 && record2.value.count == 3 {
                    isCommandChaining = (record2.value[record2.value.startIndex + 2] & 0x80) != 0
                }
            } else if record.tag == 0x73 { // 0x73: Discretionary data objects
                for record2 in TKBERTLVRecord.sequenceOfRecords(from: record.value) ?? [] {
                    let value = record2.value
                    if record2.tag == 0xC2, value.count >= 3, value.first == 0x01 {
                        // 0xC2: Algorithm attributes decryption; 0x01 RSA, then the modulus size in bits.
                        algorithm = .rsa
                        decryptionKeyBits = Int(value[value.startIndex + 1]) << 8 | Int(value[value.startIndex + 2])
                    } else if record2.tag == 0xC5, value.count >= 40 {
                        // 0xC5: Fingerprints of the signature, decryption and authentication keys.
                        let fingerprint = value.subdata(in: (value.startIndex + 20) ..< (value.startIndex + 40))
                        if fingerprint.contains(where: { $0 != 0 }) {
                            decryptionKeyFingerprint = fingerprint
                        }
                    }
                }
            }
        }
        return ApplicationRelatedData(
            isCommandChaining: isCommandChaining,
            decryptionAlgorithm: algorithm,
            decryptionKeyBits: decryptionKeyBits,
            decryptionKeyFingerprint: decryptionKeyFingerprint
        )
    }

    /// The RSA-encrypted session key from the key packet addressed to the card's decryption key, left-padded
    /// with zeros to the modulus size as the card expects. With several recipients, the packets of the other
    /// keys are skipped.
    public static func encryptedSessionKey(in ciphertext: Data, for card: ApplicationRelatedData) throws -> Data {
        guard let message = createPGPMessage(from: ciphertext), let binary = message.getBinary() else {
            throw AppError.yubiKey(.decipher(message: "Failed to read the encrypted message."))
        }
        let packets = try OpenPGPKeyPackets.sessionKeyPackets(in: binary)
        let packet: PublicKeyEncryptedSessionKey
        if let fingerprint = card.decryptionKeyFingerprint {
            let keyID = fingerprint.suffix(8)
            guard let match = packets.first(where: { $0.keyID == keyID }) else {
                let cardKeyID = keyID.map { String(format: "%02X", $0) }.joined()
                let recipients = packets.map(\.keyIDHex).joined(separator: ", ")
                throw AppError.yubiKey(.decipher(message: "This key's decryption key (\(cardKeyID)) is not a recipient of this password. Recipients: \(recipients)."))
            }
            packet = match
        } else {
            // The card did not report a fingerprint: fall back to the only RSA key packet.
            let rsaPackets = packets.filter(\.isRSA)
            guard rsaPackets.count == 1, let only = rsaPackets.first else {
                throw AppError.yubiKey(.decipher(message: "The key does not report its decryption key, and the password has several recipients."))
            }
            packet = only
        }
        guard packet.isRSA else {
            throw AppError.yubiKey(.decipher(message: "Encryption key algorithm is not supported. Supported algorithm: RSA."))
        }
        var mpi = packet.encryptedMPI1
        if let bits = card.decryptionKeyBits {
            let modulusLength = (bits + 7) / 8
            if mpi.count < modulusLength {
                mpi = Data(repeating: 0, count: modulusLength - mpi.count) + mpi
            }
        }
        return mpi
    }
}
