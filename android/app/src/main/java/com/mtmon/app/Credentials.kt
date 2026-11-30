package com.mtmon.app

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.json.JSONObject
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Saved sign-in, encrypted with an AES key that never leaves the Android Keystore. */
class Credentials(context: Context) {
    private val prefs = context.getSharedPreferences("signin", Context.MODE_PRIVATE)

    private fun key(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        gen.init(KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .build())
        return gen.generateKey()
    }

    fun save(data: JSONObject): Boolean = try {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key())
        val ct = c.doFinal(data.toString().toByteArray(Charsets.UTF_8))
        prefs.edit().putString("iv", b64(c.iv)).putString("data", b64(ct)).apply()
        true
    } catch (e: Exception) {
        false
    }

    fun load(): JSONObject? {
        val iv = prefs.getString("iv", null) ?: return null
        val ct = prefs.getString("data", null) ?: return null
        return try {
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, Base64.decode(iv, Base64.NO_WRAP)))
            JSONObject(String(c.doFinal(Base64.decode(ct, Base64.NO_WRAP)), Charsets.UTF_8))
        } catch (e: Exception) {
            forget()
            null
        }
    }

    fun forget() = prefs.edit().clear().apply()

    private fun b64(b: ByteArray) = Base64.encodeToString(b, Base64.NO_WRAP)

    companion object { private const val ALIAS = "mtmon_signin" }
}
