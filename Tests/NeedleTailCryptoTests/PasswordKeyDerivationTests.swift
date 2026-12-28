//
//  PasswordKeyDerivationTests.swift
//  needletail-crypto
//

import Crypto
import Foundation
import Testing
@testable import NeedleTailCrypto

@Suite("Password key derivation")
struct PasswordKeyDerivationTests {
    private func hex(_ key: SymmetricKey) -> String {
        key.withUnsafeBytes { $0.map { String(format: "%02x", $0) }.joined() }
    }

    @Test("Matches the published PBKDF2-HMAC-SHA512 values")
    func knownValues() {
        let crypto = NeedleTailCrypto()
        let password = Data("password".utf8), salt = Data("salt".utf8)
        #expect(hex(crypto.derivePasswordSymmetricKey(password: password, salt: salt, iterations: 1))
            == "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252")
        #expect(hex(crypto.derivePasswordSymmetricKey(password: password, salt: salt, iterations: 2))
            == "e1d9c16aa681708a45f5c7c4e215ceb66e011a2e9f0040713f18aefdb866d53c")
        #expect(hex(crypto.derivePasswordSymmetricKey(password: password, salt: salt, iterations: 4096))
            == "d197b1b33db0143e018b12f3d1d1479e6cdebdcc97c5c0f87f6902e072f457b5")
    }

    @Test("Gives the same key as the portable derivation for every input shape")
    func sameAsPortable() {
        let crypto = NeedleTailCrypto()
        let passwords = [Data(), Data([0]), Data("pässwörd 🔑".utf8), Data(repeating: 0xAB, count: 128),
                         Data(repeating: 0x11, count: 129), Data(repeating: 0, count: 300).dropFirst(7)]
        let salts = [Data(), Data([1]), Data(repeating: 7, count: 32), Data(repeating: 9, count: 200).dropFirst(3)]
        for password in passwords {
            for salt in salts {
                for iterations in [1, 2, 3, 1_000] {
                    let fast = crypto.derivePasswordSymmetricKey(password: password, salt: salt, iterations: iterations)
                    let portable = crypto.derivePasswordSymmetricKeyPortable(password: password, salt: salt, iterations: iterations)
                    #expect(fast == portable, "password \(password.count) bytes, salt \(salt.count) bytes, \(iterations) rounds")
                }
            }
        }
    }

    @Test("The app's work factor gives the same key both ways")
    func appWorkFactor() {
        let crypto = NeedleTailCrypto()
        let password = Data("correct horse".utf8), salt = Data(repeating: 3, count: 32)
        #expect(crypto.derivePasswordSymmetricKey(password: password, salt: salt, iterations: 210_000)
            == crypto.derivePasswordSymmetricKeyPortable(password: password, salt: salt, iterations: 210_000))
    }
}

extension PasswordKeyDerivationTests {
    @Test("The library's derivation is the faster one at the app's work factor")
    func fasterThanWrittenOut() {
        let crypto = NeedleTailCrypto(), clock = ContinuousClock()
        let password = Data("correct horse".utf8), salt = Data(repeating: 3, count: 32)
        let library = clock.measure { _ = crypto.derivePasswordSymmetricKey(password: password, salt: salt, iterations: 210_000) }
        let writtenOut = clock.measure { _ = crypto.derivePasswordSymmetricKeyPortable(password: password, salt: salt, iterations: 210_000) }
        print("PBKDF2 library \(library) written out \(writtenOut)")
        #expect(library < writtenOut)
    }
}
