package com.sable.ffcapture

import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

object CryptoEngine {
    private val AES_KEY = "Yg&tc%DEuh6%Zc^8".toByteArray(Charsets.ISO_8859_1)
    private val AES_IV  = "6oyZDr22E3ychjM%".toByteArray(Charsets.ISO_8859_1)

    fun decryptAesCbc(ciphertext: ByteArray): ByteArray? {
        return try {
            if (ciphertext.isEmpty() || ciphertext.size % 16 != 0) return null
            val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
            cipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(AES_KEY, "AES"),
                IvParameterSpec(AES_IV)
            )
            cipher.doFinal(ciphertext)
        } catch (e: Exception) {
            null
        }
    }

    fun isProbablyEncrypted(data: ByteArray): Boolean =
        data.isNotEmpty() && data.size % 16 == 0
}
