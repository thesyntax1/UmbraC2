package io.umbra.beacon

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * The vault: the files of the implant, sealed at rest.
 *
 * The watcher queue holds the loot of the phone -- the messages, what was
 * copied, what was typed -- and the state of the evasion engine holds the
 * settings of the implant.  Written in the clear they are one file read
 * away from anybody who can look at the storage of the phone, and the
 * desktop implant does not leave its state in the clear either.
 *
 * The seal is AES-256-GCM under a key that never leaves the AndroidKeyStore:
 * the key is generated once, bound to this application, and the bytes on
 * the disk are `UMV1` magic, the nonce and the ciphertext.  A file without
 * the magic is a legacy file written before the vault existed: it is read
 * in the clear once, and the next write seals it.
 *
 * A keystore that refuses is not a reason to write in the clear instead:
 * the write fails and the caller keeps the old file, the way every other
 * failure of the queue is already treated.
 */
object Vault {
    /** The key of the vault in the keystore of the platform. */
    private const val ALIAS = "umbra.vault.v1"

    /** The magic of a sealed file. */
    private val MAGIC = byteArrayOf(0x55, 0x4D, 0x56, 0x31)

    /** The length of the nonce of the GCM seal. */
    private const val IV_LEN = 12

    /** The authentication tag of the GCM seal, in bits. */
    private const val TAG_BITS = 128

    /** Whether the bytes carry the seal of the vault. */
    fun isVaulted(data: ByteArray): Boolean =
        data.size > MAGIC.size + IV_LEN &&
            MAGIC.indices.all { data[it] == MAGIC[it] }

    /** Seal the bytes: magic, nonce, ciphertext. */
    fun encrypt(plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key())
        val sealed = cipher.doFinal(plaintext)
        val out = ByteArray(MAGIC.size + IV_LEN + sealed.size)
        MAGIC.copyInto(out)
        cipher.iv.copyInto(out, MAGIC.size)
        sealed.copyInto(out, MAGIC.size + IV_LEN)
        return out
    }

    /** Open a sealed file.  The caller decides what an unopenable file means. */
    fun decrypt(data: ByteArray): ByteArray {
        require(isVaulted(data)) { "not a vaulted file" }
        val iv = data.copyOfRange(MAGIC.size, MAGIC.size + IV_LEN)
        val sealed = data.copyOfRange(MAGIC.size + IV_LEN, data.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(TAG_BITS, iv))
        return cipher.doFinal(sealed)
    }

    /** The key: read from the keystore, or generated there the first time. */
    private fun key(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore")
        store.load(null)
        (store.getEntry(ALIAS, null) as? KeyStore.SecretKeyEntry)?.let { return it.secretKey }
        val generated = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val spec = KeyGenParameterSpec.Builder(
            ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        generated.init(spec)
        return generated.generateKey()
    }
}
