package com.eatthefrog.focus

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.room.*
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Room holds only the latest accepted full policy, not browsing events. */
@Entity(tableName = "policy")
data class PolicyRecord(@PrimaryKey val id: Int = 1, val version: Long, val json: String)

@Dao
interface PolicyDao {
    @Query("SELECT * FROM policy WHERE id = 1") suspend fun current(): PolicyRecord?

    @Insert(onConflict = OnConflictStrategy.REPLACE) suspend fun save(record: PolicyRecord)
}

@Database(entities = [PolicyRecord::class], version = 1, exportSchema = false)
abstract class FocusDatabase : RoomDatabase() {
    abstract fun policies(): PolicyDao
}

/**
 * AES-GCM secrets use a non-exportable Android Keystore key. Backups are disabled because
 * ciphertext is bound to this installation's key material.
 */
class SecretStore(context: Context) {
    private val preferences = context.getSharedPreferences("focus-secrets", Context.MODE_PRIVATE)
    private val alias = "focus-v1-secrets"

    private fun key(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        return store.getKey(alias, null) as? SecretKey
            ?: KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
                .apply {
                    init(
                        KeyGenParameterSpec.Builder(
                                alias,
                                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                            )
                            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                            .build()
                    )
                }
                .generateKey()
    }

    @Synchronized
    fun set(name: String, value: String) {
        if (value.isEmpty()) {
            preferences.edit().remove(name).commit()
            return
        }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key())
        val bytes = cipher.iv + cipher.doFinal(value.toByteArray(Charsets.UTF_8))
        check(
            preferences
                .edit()
                .putString(name, Base64.encodeToString(bytes, Base64.NO_WRAP))
                .commit()
        )
    }

    @Synchronized
    fun get(name: String): String {
        val encoded = preferences.getString(name, null) ?: return ""
        return runCatching {
                val bytes = Base64.decode(encoded, Base64.NO_WRAP)
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(
                    Cipher.DECRYPT_MODE,
                    key(),
                    GCMParameterSpec(128, bytes.copyOfRange(0, 12)),
                )
                String(cipher.doFinal(bytes.copyOfRange(12, bytes.size)), Charsets.UTF_8)
            }
            .getOrElse {
                preferences.edit().remove(name).commit()
                ""
            }
    }
}
