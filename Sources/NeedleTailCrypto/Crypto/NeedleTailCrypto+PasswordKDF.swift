//
//  NeedleTailCrypto+PasswordKDF.swift
//  needletail-crypto
//
//  Password-based key derivation for at-rest keys. `deriveStrictSymmetricKey`
//  (kept for compatibility) is a single HKDF over the password that ignores its
//  salt; it offers no work factor and no per-device separation. This derivation
//  is PBKDF2-HMAC-SHA512 (RFC 8018) over the real salt.
//

import Crypto
import Foundation
#if canImport(CommonCrypto)
import CommonCrypto
#endif

extension NeedleTailCrypto {
    /// PBKDF2-HMAC-SHA512 with a 32-byte output.
    ///
    /// - Parameters:
    ///   - password: UTF-8 password bytes.
    ///   - salt: Random per-device salt; different salts give unrelated keys.
    ///   - iterations: Work factor. Callers pick it by deployment; the output is
    ///     stable for a given (password, salt, iterations).
    public func derivePasswordSymmetricKey(
        password: Data,
        salt: Data,
        iterations: Int
    ) -> SymmetricKey {
        precondition(iterations >= 1, "PBKDF2 requires at least one iteration")
        #if canImport(CommonCrypto)
        // The system's PBKDF2 gives the same bytes about eight times faster.
        if let iterationCount = UInt32(exactly: iterations),
           let derived = Self.systemPBKDF2(password: password, salt: salt, iterations: iterationCount) {
            return SymmetricKey(data: derived)
        }
        #endif
        return derivePasswordSymmetricKeyPortable(password: password, salt: salt, iterations: iterations)
    }

    #if canImport(CommonCrypto)
    private static func systemPBKDF2(password: Data, salt: Data, iterations: UInt32) -> Data? {
        guard !password.isEmpty else { return nil }
        var derived = [UInt8](repeating: 0, count: 32)
        let passwordBytes = [UInt8](password)
        let saltBytes = [UInt8](salt)
        let status = passwordBytes.withUnsafeBufferPointer { passwordPointer in
            passwordPointer.withMemoryRebound(to: CChar.self) { characters in
                CCKeyDerivationPBKDF(
                    CCPBKDFAlgorithm(kCCPBKDF2),
                    characters.baseAddress, characters.count,
                    saltBytes, saltBytes.count,
                    CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA512),
                    iterations,
                    &derived, derived.count)
            }
        }
        return status == kCCSuccess ? Data(derived) : nil
    }
    #endif

    /// The same derivation in portable code: used where the system has no
    /// PBKDF2, and as the reference the fast path is tested against.
    func derivePasswordSymmetricKeyPortable(
        password: Data,
        salt: Data,
        iterations: Int
    ) -> SymmetricKey {
        let key = SymmetricKey(data: password)
        // dkLen == hLen for SHA-512 → exactly one block, INT(1) big-endian.
        var block = salt
        block.append(contentsOf: [0, 0, 0, 1])
        var u = Data(HMAC<SHA512>.authenticationCode(for: block, using: key))
        var t = u
        for _ in 1..<iterations {
            u = Data(HMAC<SHA512>.authenticationCode(for: u, using: key))
            for index in t.indices {
                t[index] ^= u[index]
            }
        }
        return SymmetricKey(data: t.prefix(32))
    }
}
