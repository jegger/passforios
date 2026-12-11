//
//  OpenPGPKeyPackets.swift
//  passKit
//
//  Reads the public-key encrypted session key packets (PKESK, RFC 4880 5.1) at the start of an
//  OpenPGP message, so that a hardware token can be given the one encrypted to its own key.
//

import Foundation

public struct PublicKeyEncryptedSessionKey: Equatable {
    /// The 8-byte key ID of the (sub)key the session key is encrypted to; all zero for a hidden recipient.
    public let keyID: Data
    /// The public-key algorithm (1, 2: RSA; 16: Elgamal; 18: ECDH).
    public let algorithm: UInt8
    /// The first MPI's value without its length prefix: for RSA, the encrypted session key m^e mod n.
    public let encryptedMPI1: Data

    public var keyIDHex: String {
        keyID.map { String(format: "%02X", $0) }.joined()
    }

    public var isRSA: Bool {
        algorithm == 1 || algorithm == 2
    }
}

public enum OpenPGPKeyPackets {
    /// The version 3 PKESK packets of a binary OpenPGP message, in order. Reading stops at the first packet
    /// that is neither a PKESK nor a symmetric-key encrypted session key, i.e. at the encrypted data.
    public static func sessionKeyPackets(in message: Data) throws -> [PublicKeyEncryptedSessionKey] {
        let bytes = [UInt8](message)
        var offset = 0
        var result: [PublicKeyEncryptedSessionKey] = []

        while offset < bytes.count {
            let header = bytes[offset]
            guard header & 0x80 != 0 else {
                throw AppError.decryption
            }
            var tag: UInt8
            var length: Int
            var bodyStart: Int

            if header & 0x40 != 0 {
                // New packet format.
                tag = header & 0x3F
                guard offset + 1 < bytes.count else {
                    throw AppError.decryption
                }
                let first = Int(bytes[offset + 1])
                switch first {
                case 0 ..< 192:
                    length = first
                    bodyStart = offset + 2
                case 192 ..< 224:
                    guard offset + 2 < bytes.count else {
                        throw AppError.decryption
                    }
                    length = ((first - 192) << 8) + Int(bytes[offset + 2]) + 192
                    bodyStart = offset + 3
                case 255:
                    guard offset + 5 < bytes.count else {
                        throw AppError.decryption
                    }
                    length = bytes[(offset + 2) ... (offset + 5)].reduce(0) { $0 << 8 | Int($1) }
                    bodyStart = offset + 6
                default:
                    // Partial body lengths are only allowed for data packets, which end the key packets.
                    return result
                }
            } else {
                // Old packet format.
                tag = (header >> 2) & 0x0F
                switch header & 0x03 {
                case 0:
                    guard offset + 1 < bytes.count else {
                        throw AppError.decryption
                    }
                    length = Int(bytes[offset + 1])
                    bodyStart = offset + 2
                case 1:
                    guard offset + 2 < bytes.count else {
                        throw AppError.decryption
                    }
                    length = Int(bytes[offset + 1]) << 8 | Int(bytes[offset + 2])
                    bodyStart = offset + 3
                case 2:
                    guard offset + 4 < bytes.count else {
                        throw AppError.decryption
                    }
                    length = bytes[(offset + 1) ... (offset + 4)].reduce(0) { $0 << 8 | Int($1) }
                    bodyStart = offset + 5
                default:
                    // Indeterminate length: only data packets use it.
                    return result
                }
            }

            guard tag == 1 || tag == 3 else {
                return result
            }
            let bodyEnd = bodyStart + length
            guard bodyEnd <= bytes.count else {
                throw AppError.decryption
            }
            if tag == 1, let packet = parsePKESK(Array(bytes[bodyStart ..< bodyEnd])) {
                result.append(packet)
            }
            offset = bodyEnd
        }
        return result
    }

    /// The version 3 PKESK body: version, key ID, algorithm, then algorithm-specific MPIs. Other versions are
    /// skipped (nil).
    static func parsePKESK(_ body: [UInt8]) -> PublicKeyEncryptedSessionKey? {
        guard body.count >= 12, body[0] == 3 else {
            return nil
        }
        let keyID = Data(body[1 ..< 9])
        let algorithm = body[9]
        let bits = Int(body[10]) << 8 | Int(body[11])
        let mpiLength = (bits + 7) / 8
        guard 12 + mpiLength <= body.count else {
            return nil
        }
        return PublicKeyEncryptedSessionKey(keyID: keyID, algorithm: algorithm, encryptedMPI1: Data(body[12 ..< 12 + mpiLength]))
    }

    /// The PKESK encrypted to the key with the given fingerprint (its key ID being the fingerprint's last
    /// 8 bytes, for v4 keys).
    public static func sessionKeyPacket(forKeyFingerprint fingerprint: Data, in message: Data) throws -> PublicKeyEncryptedSessionKey? {
        guard fingerprint.count >= 8 else {
            return nil
        }
        let keyID = fingerprint.suffix(8)
        return try sessionKeyPackets(in: message).first { $0.keyID == keyID }
    }
}
