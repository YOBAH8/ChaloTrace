import CryptoKit
import Foundation
import Security
import chalotrace

final class KeychainEd25519Signer: NativePrivateKey, @unchecked Sendable {
    private let privateKey: Curve25519.Signing.PrivateKey

    init(account: String) throws {
        guard !account.isEmpty else {
            throw NativeSignerError.OperationFailed(message: "keychain account cannot be empty")
        }
        privateKey = try Self.loadOrCreate(account: account)
    }

    func publicKey() throws -> Data {
        privateKey.publicKey.rawRepresentation
    }

    func sign(message: Data) throws -> Data {
        do {
            return try privateKey.signature(for: message)
        } catch {
            throw NativeSignerError.OperationFailed(message: error.localizedDescription)
        }
    }

    private static func loadOrCreate(account: String) throws -> Curve25519.Signing.PrivateKey {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "org.chalotrace.ed25519",
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecSuccess {
            guard let data = result as? Data else {
                throw NativeSignerError.OperationFailed(message: "keychain returned invalid key data")
            }
            return try Curve25519.Signing.PrivateKey(rawRepresentation: data)
        }
        guard status == errSecItemNotFound else {
            throw NativeSignerError.OperationFailed(
                message: "keychain read failed with status \(status)"
            )
        }

        let key = Curve25519.Signing.PrivateKey()
        var insertion = query
        insertion.removeValue(forKey: kSecReturnData as String)
        insertion.removeValue(forKey: kSecMatchLimit as String)
        insertion[kSecValueData as String] = key.rawRepresentation
        insertion[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let insertStatus = SecItemAdd(insertion as CFDictionary, nil)
        if insertStatus == errSecDuplicateItem {
            return try loadOrCreate(account: account)
        }
        guard insertStatus == errSecSuccess else {
            throw NativeSignerError.OperationFailed(
                message: "keychain write failed with status \(insertStatus)"
            )
        }
        return key
    }
}
