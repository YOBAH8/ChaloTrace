package org.chalotrace.mobile

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import uniffi.chalotrace.NativePrivateKey
import uniffi.chalotrace.NativeSignerException
import java.security.GeneralSecurityException
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.security.interfaces.EdECPublicKey

class AndroidKeyStoreSigner(alias: String) : NativePrivateKey {
    private val privateKey = loadOrCreate(alias)
    private val publicKey = keyStore().getCertificate(alias).publicKey as EdECPublicKey

    override fun publicKey(): ByteArray =
        try {
            val point = publicKey.point
            val encodedY = point.y.toByteArray()
            val magnitude =
                if (encodedY.size == 33 && encodedY[0] == 0.toByte()) {
                    encodedY.copyOfRange(1, encodedY.size)
                } else {
                    encodedY
                }
            if (magnitude.size > 32) {
                throw IllegalStateException("Android returned an invalid Ed25519 public key")
            }

            ByteArray(32).also { raw ->
                magnitude.indices.forEach { index ->
                    raw[index] = magnitude[magnitude.lastIndex - index]
                }
                if (point.isXOdd) {
                    raw[31] = (raw[31].toInt() or 0x80).toByte()
                }
            }
        } catch (error: IllegalStateException) {
            throw NativeSignerException.OperationFailed(
                error.message ?: "Android Keystore could not provide the public key",
            )
        }

    override fun sign(message: ByteArray): ByteArray {
        try {
            return Signature.getInstance("Ed25519").run {
                initSign(privateKey)
                update(message)
                sign()
            }
        } catch (error: GeneralSecurityException) {
            throw NativeSignerException.OperationFailed(
                error.message ?: "Android Keystore signing failed",
            )
        }
    }

    private fun loadOrCreate(alias: String): java.security.PrivateKey = synchronized(keyLock) {
        require(alias.isNotBlank()) { "key alias cannot be blank" }
        check(Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            "Android Keystore Ed25519 signing requires Android 13 (API 33) or later"
        }
        val keyStore = keyStore()
        if (!keyStore.containsAlias(alias)) {
            try {
                val generator = KeyPairGenerator.getInstance("Ed25519", "AndroidKeyStore")
                generator.initialize(
                    KeyGenParameterSpec.Builder(
                        alias,
                        KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
                    ).build(),
                )
                generator.generateKeyPair()
            } catch (error: GeneralSecurityException) {
                throw IllegalStateException(
                    "this Android Keystore does not support Ed25519; no software-key fallback is used",
                    error,
                )
            }
        }
        keyStore.getKey(alias, null) as? java.security.PrivateKey
            ?: error("Android Keystore did not return a private signing key")
    }

    private fun keyStore(): KeyStore =
        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private companion object {
        val keyLock = Any()
    }
}
