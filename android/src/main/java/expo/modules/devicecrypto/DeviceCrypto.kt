package expo.modules.devicecrypto

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties.AUTH_BIOMETRIC_STRONG
import android.security.keystore.KeyProperties.AUTH_DEVICE_CREDENTIAL
import android.security.keystore.KeyProperties.DIGEST_SHA1
import android.security.keystore.KeyProperties.DIGEST_SHA256
import android.security.keystore.KeyProperties.ENCRYPTION_PADDING_RSA_OAEP
import android.security.keystore.KeyProperties.ENCRYPTION_PADDING_RSA_PKCS1
import android.security.keystore.KeyProperties.SIGNATURE_PADDING_RSA_PKCS1
import android.security.keystore.KeyProperties.SIGNATURE_PADDING_RSA_PSS
import android.security.keystore.KeyProperties.KEY_ALGORITHM_EC
import android.security.keystore.KeyProperties.KEY_ALGORITHM_RSA
import android.security.keystore.KeyProperties.KEY_ALGORITHM_ML_DSA_65
import android.security.keystore.KeyProperties.KEY_ALGORITHM_ML_DSA_87
import android.security.keystore.KeyProperties.PURPOSE_DECRYPT
import android.security.keystore.KeyProperties.PURPOSE_ENCRYPT
import android.security.keystore.KeyProperties.PURPOSE_SIGN
import android.security.keystore.KeyProperties.PURPOSE_VERIFY
import android.security.keystore.KeyProperties.PURPOSE_AGREE_KEY
import android.util.Base64
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import expo.modules.kotlin.Promise
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition
import expo.modules.kotlin.types.Enumerable
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.AlgorithmParameterSpec
import java.security.spec.MGF1ParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import javax.crypto.spec.SecretKeySpec


enum class GenerateKeyPairResult(val value: String) : Enumerable {
  KEY_PAIR_GENERATED("KEY_PAIR_GENERATED"),
  KEY_PAIR_ALREADY_EXISTS("KEY_PAIR_ALREADY_EXISTS"),
  NOT_AVAILABLE("NOT_AVAILABLE"),
}

enum class AuthCheckResult(val value: String) : Enumerable {
  AVAILABLE("AVAILABLE"),
  UNAVAILABLE("UNAVAILABLE"),
  NO_HARDWARE("NO_HARDWARE"),
}

enum class AuthMethod {
  PASSCODE,
  PASSCODE_OR_BIOMETRIC,
}

enum class AlgorithmType {
  ML_DSA_65,
  ML_DSA_87,
  ECDSA_SECP256R1_SHA256,
  RSA_2048_PKCS1,
  RSA_2048_OAEP_SHA1,
  RSA_4096_PKCS1,
  RSA_4096_OAEP_SHA1,
  ECIES_P256_AES256_GCM,
  ECIES_P256_CHACHA20_POLY1305,
  RSA_SHA256,
  RSA_SHA256_PSS,
  RSA_4096_SHA256,
  RSA_4096_SHA256_PSS
}

enum class PostQuantumAlgorithmType {
  ML_DSA_65,
  ML_DSA_87;

  companion object {
    private val names = entries.map { it.name }.toSet()
    operator fun contains(algo: AlgorithmType) = algo.name in names
  }
}

enum class Purpose {
  ENCRYPT,
  SIGN,
}

class DeviceCryptoModule : Module() {
  private fun toAndroidAlgo(algorithm: AlgorithmType): String {
    return when (algorithm) {
      AlgorithmType.ML_DSA_65 -> "ML-DSA-65"
      AlgorithmType.ML_DSA_87 -> "ML-DSA-87"
      AlgorithmType.ECDSA_SECP256R1_SHA256 -> "SHA256withECDSA"
      AlgorithmType.RSA_2048_PKCS1 -> "RSA/ECB/PKCS1Padding"
      AlgorithmType.RSA_4096_PKCS1 -> "RSA/ECB/PKCS1Padding"
      AlgorithmType.RSA_2048_OAEP_SHA1 -> "RSA/ECB/OAEPwithSHA-1AndMGF1Padding"
      AlgorithmType.RSA_4096_OAEP_SHA1 -> "RSA/ECB/OAEPwithSHA-1AndMGF1Padding"
      AlgorithmType.ECIES_P256_AES256_GCM -> "AES/GCM/NoPadding"
      AlgorithmType.ECIES_P256_CHACHA20_POLY1305 -> "ChaCha20/Poly1305/NoPadding"
      AlgorithmType.RSA_SHA256 -> "SHA256withRSA"
      AlgorithmType.RSA_4096_SHA256 -> "SHA256withRSA"
      AlgorithmType.RSA_SHA256_PSS -> "SHA256withRSA/PSS"
      AlgorithmType.RSA_4096_SHA256_PSS -> "SHA256withRSA/PSS"
      else -> throw Exception("INVALID_ALGORITHM_TYPE")
    }
  }

  private fun getOaepSpec(algoType: AlgorithmType): AlgorithmParameterSpec? {
    return when (algoType) {
      AlgorithmType.RSA_2048_OAEP_SHA1,
      AlgorithmType.RSA_4096_OAEP_SHA1 -> OAEPParameterSpec(
        "SHA-1",
        "MGF1",
        MGF1ParameterSpec.SHA1,
        PSource.PSpecified.DEFAULT
      )
      else -> null
    }
  }

  private fun isAvailable(): Boolean {
    val pm = appContext.reactContext?.packageManager ?: return false
    val hardwareKeystore = pm.hasSystemFeature(PackageManager.FEATURE_HARDWARE_KEYSTORE)
    return hardwareKeystore
  }

  private fun isStrongBoxAvailable(): Boolean {
    val pm = appContext.reactContext?.packageManager ?: return false
    val strongboxKeystore = pm.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
    return strongboxKeystore
  }

  private fun isPostQuantumAvailable(): Boolean {
    val pm = appContext.reactContext?.packageManager ?: return false
    return pm.hasSystemFeature(PackageManager.FEATURE_HARDWARE_KEYSTORE, 500)
  }

  private fun isStrongBoxPostQuantumAvailable(): Boolean {
    val pm = appContext.reactContext?.packageManager ?: return false
    return pm.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE, 500)
  }

  private fun isKeyStoreRequireAuthentication(entry: KeyStore.PrivateKeyEntry): Boolean {
    val keyFactory = KeyFactory.getInstance(entry.privateKey.algorithm, "AndroidKeyStore")
    val keyInfo = keyFactory.getKeySpec(entry.privateKey, KeyInfo::class.java)
    return keyInfo.isUserAuthenticationRequired
  }

  private fun getKeyStoreEntry(alias: String): KeyStore.Entry? {
    return KeyStore.getInstance("AndroidKeyStore").apply {
      load(null)
    }.getEntry(alias, null)
  }

  private fun buildMLDSA(
    alias: String,
    algo: String,
    reqAuth: Boolean,
    reqUnlocked: Boolean,
    strongBox: Boolean
  ): KeyPairGenerator {
    val kpg = KeyPairGenerator.getInstance(algo, "AndroidKeyStore")
    val parameterSpec = KeyGenParameterSpec.Builder(
      alias,
      PURPOSE_SIGN
    ).run {
      setIsStrongBoxBacked(strongBox)
      setUserAuthenticationRequired(reqAuth)
      setUnlockedDeviceRequired(reqUnlocked)
      if (reqAuth) {
        setUserAuthenticationParameters(
          30,
          AUTH_BIOMETRIC_STRONG or AUTH_DEVICE_CREDENTIAL
        )
      }
      build()
    }
    kpg.initialize(parameterSpec)
    return kpg
  }

  private fun buildECDSA(
    alias: String, 
    digest: String?,
    reqAuth: Boolean,
    reqUnlocked: Boolean,
    strongBox: Boolean): KeyPairGenerator {
    val kpg: KeyPairGenerator = KeyPairGenerator.getInstance(
      KEY_ALGORITHM_EC,
      "AndroidKeyStore"
    )

    val parameterSpec: KeyGenParameterSpec = KeyGenParameterSpec.Builder(
      alias,
      PURPOSE_SIGN or PURPOSE_VERIFY
    ).run {
      if (digest != null) {
        setDigests(digest)
      }
      setIsStrongBoxBacked(strongBox)
      setUserAuthenticationRequired(reqAuth)
      setUnlockedDeviceRequired(reqUnlocked)
      if (reqAuth) {
        setUserAuthenticationParameters(
          30, // 30 seconds
          AUTH_BIOMETRIC_STRONG or AUTH_DEVICE_CREDENTIAL
        )
      }
      build()
    }
    kpg.initialize(parameterSpec)
    return kpg
  }

  private fun buildRSA(
    alias: String, 
    digest: String?,
    purpose: Purpose,
    padding: String?,
    keySize: Int,
    reqAuth: Boolean,
    reqUnlocked: Boolean,
    strongBox: Boolean): KeyPairGenerator {
    val kpg: KeyPairGenerator = KeyPairGenerator.getInstance(
      KEY_ALGORITHM_RSA,
      "AndroidKeyStore"
    )

    val parameterSpec: KeyGenParameterSpec = KeyGenParameterSpec.Builder(
      alias,
      when (purpose) {
        Purpose.ENCRYPT -> PURPOSE_ENCRYPT or PURPOSE_DECRYPT
        Purpose.SIGN -> PURPOSE_SIGN or PURPOSE_VERIFY
      }
    ).run {
      if (digest != null) {
        setDigests(digest)
      }
      if (padding != null && purpose == Purpose.ENCRYPT) {
        setEncryptionPaddings(padding)
      }
      if (padding != null && purpose == Purpose.SIGN) {
        setSignaturePaddings(padding)
      }
      setIsStrongBoxBacked(strongBox)
      setKeySize(keySize)
      setUserAuthenticationRequired(reqAuth)
      setUnlockedDeviceRequired(reqUnlocked)
      if (reqAuth) {
        setUserAuthenticationParameters(
          30, // 30 seconds
          AUTH_BIOMETRIC_STRONG or AUTH_DEVICE_CREDENTIAL
        )
      }
      build()
    }
    kpg.initialize(parameterSpec)
    return kpg
  }

  private fun buildECIES(
    alias: String,
    digest: String?,
    reqAuth: Boolean,
    reqUnlocked: Boolean,
    strongBox: Boolean): KeyPairGenerator {
    val kpg: KeyPairGenerator = KeyPairGenerator.getInstance(
      KEY_ALGORITHM_EC,
      "AndroidKeyStore"
    )

    val parameterSpec: KeyGenParameterSpec = KeyGenParameterSpec.Builder(
      alias,
      PURPOSE_AGREE_KEY
    ).run {
      if (digest != null) {
        setDigests(digest)
      }
      setIsStrongBoxBacked(strongBox)
      setUserAuthenticationRequired(reqAuth)
      setUnlockedDeviceRequired(reqUnlocked)
      if (reqAuth) {
        setUserAuthenticationParameters(
          30, // 30 seconds
          AUTH_BIOMETRIC_STRONG or AUTH_DEVICE_CREDENTIAL
        )
      }
      build()
    }

    kpg.initialize(parameterSpec)
    return kpg
  }

  private fun showAuthPrompt(
    onSuccess: () -> Unit,
    onError: (String) -> Unit,
    title: String = "Unlock",
    subtitle: String = "Enter your PIN to continue",
    authMethod: AuthMethod
  ) {
    val activity = appContext.currentActivity as? FragmentActivity ?: run {
      onError("No active FragmentActivity found")
      return
    }

    activity.runOnUiThread {
      val executor = ContextCompat.getMainExecutor(activity)
      val biometricPrompt = BiometricPrompt(
        activity,
        executor,
        object : BiometricPrompt.AuthenticationCallback() {

          override fun onAuthenticationSucceeded(
            result: BiometricPrompt.AuthenticationResult
          ) {
            super.onAuthenticationSucceeded(result)
            onSuccess()
          }

          override fun onAuthenticationError(
            errorCode: Int,
            errString: CharSequence
          ) {
            super.onAuthenticationError(errorCode, errString)
            onError(errString.toString())
          }
        }
      )

      val promptInfo = BiometricPrompt.PromptInfo.Builder()
        .setTitle(title)
        .setSubtitle(subtitle)
        .setAllowedAuthenticators(
          when (authMethod) {
            AuthMethod.PASSCODE -> DEVICE_CREDENTIAL
            AuthMethod.PASSCODE_OR_BIOMETRIC -> BIOMETRIC_STRONG or DEVICE_CREDENTIAL
          }
        )
        .build()

      biometricPrompt.authenticate(promptInfo)
    }
  }

  private fun isAuthCheckAvailable(): AuthCheckResult {
    val biometricManager = BiometricManager.from(appContext.reactContext as Context)
    return when (biometricManager.canAuthenticate(BIOMETRIC_STRONG or DEVICE_CREDENTIAL)) {
      BiometricManager.BIOMETRIC_SUCCESS -> AuthCheckResult.AVAILABLE
      BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE -> AuthCheckResult.NO_HARDWARE
      BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE -> AuthCheckResult.UNAVAILABLE
      else -> AuthCheckResult.UNAVAILABLE
    }
  }

  private fun generateKeyPair(alias: String, o: Map<String, Any?>): GenerateKeyPairResult {
    val reqAuth = o["reqAuth"] as Boolean
    val reqUnlocked = o["reqUnlocked"] as Boolean
    val algoType = AlgorithmType.valueOf(o["algoType"] as String)
    val minSdk = when (algoType) {
      AlgorithmType.ECIES_P256_AES256_GCM,
      AlgorithmType.ECIES_P256_CHACHA20_POLY1305 -> Build.VERSION_CODES.S
      else -> Build.VERSION_CODES.R
    }
    if (Build.VERSION.SDK_INT < minSdk) {
      return GenerateKeyPairResult.NOT_AVAILABLE
    }
    if (reqAuth && isAuthCheckAvailable() != AuthCheckResult.AVAILABLE) {
      throw Exception("NO_AUTH_AVAILABLE")
    }
    if (!isAvailable()) {
      return GenerateKeyPairResult.NOT_AVAILABLE
    }
    if (algoType in PostQuantumAlgorithmType && !isPostQuantumAvailable()) {
      return GenerateKeyPairResult.NOT_AVAILABLE
    }
    if (getKeyStoreEntry(alias) != null) {
      return GenerateKeyPairResult.KEY_PAIR_ALREADY_EXISTS
    }

    val preferStrongBox = o["preferStrongBox"] as Boolean
    val strongBox = preferStrongBox && isStrongBoxAvailable()
    val strongBoxPostQuantum = preferStrongBox && isStrongBoxPostQuantumAvailable()

    val kpg = when (algoType) {
      AlgorithmType.ML_DSA_65 -> buildMLDSA(
        alias = alias,
        algo = KEY_ALGORITHM_ML_DSA_65,
        reqAuth = reqAuth,
        reqUnlocked = reqUnlocked,
        strongBox = strongBoxPostQuantum
      )
      AlgorithmType.ML_DSA_87 -> buildMLDSA(
        alias = alias,
        algo = KEY_ALGORITHM_ML_DSA_87,
        reqAuth = reqAuth,
        reqUnlocked = reqUnlocked,
        strongBox = strongBoxPostQuantum
      )
      AlgorithmType.ECDSA_SECP256R1_SHA256 -> buildECDSA(
        alias = alias,
        digest = DIGEST_SHA256,
        reqAuth = reqAuth,
        reqUnlocked = reqUnlocked,
        strongBox = strongBox
      )
      AlgorithmType.RSA_2048_PKCS1 -> buildRSA(
        alias = alias,
        digest = null,
        purpose = Purpose.ENCRYPT,
        padding = ENCRYPTION_PADDING_RSA_PKCS1,
        keySize = 2048,
        reqAuth = reqAuth,
        reqUnlocked = reqUnlocked,
        strongBox = strongBox
      )
      AlgorithmType.RSA_2048_OAEP_SHA1 -> buildRSA(
        alias = alias,
        digest = DIGEST_SHA1,
        purpose = Purpose.ENCRYPT,
        padding = ENCRYPTION_PADDING_RSA_OAEP,
        keySize = 2048,
        reqAuth = reqAuth,
        reqUnlocked = reqUnlocked,
        strongBox = strongBox
      )
      AlgorithmType.RSA_4096_PKCS1 -> buildRSA(
        alias = alias,
        digest = null,
        purpose = Purpose.ENCRYPT,
        padding = ENCRYPTION_PADDING_RSA_PKCS1,
        keySize = 4096,
        reqAuth = reqAuth,
        reqUnlocked = reqUnlocked,
        strongBox = false
      )
      AlgorithmType.RSA_4096_OAEP_SHA1 -> buildRSA(
        alias = alias,
        digest = DIGEST_SHA1,
        purpose = Purpose.ENCRYPT,
        padding = ENCRYPTION_PADDING_RSA_OAEP,
        keySize = 4096,
        reqAuth = reqAuth,
        reqUnlocked = reqUnlocked,
        strongBox = false
      )
      AlgorithmType.ECIES_P256_AES256_GCM -> buildECIES(
        alias = alias,
        digest = null,
        reqAuth = reqAuth,
        reqUnlocked = reqUnlocked,
        strongBox = strongBox
      )
      AlgorithmType.ECIES_P256_CHACHA20_POLY1305 -> buildECIES(
        alias = alias,
        digest = null,
        reqAuth = reqAuth,
        reqUnlocked = reqUnlocked,
        strongBox = strongBox
      )
      AlgorithmType.RSA_SHA256 -> buildRSA(
        alias = alias,
        digest = DIGEST_SHA256,
        purpose = Purpose.SIGN,
        padding = SIGNATURE_PADDING_RSA_PKCS1,
        keySize = 2048,
        reqAuth = reqAuth,
        reqUnlocked = reqUnlocked,
        strongBox = strongBox
      )
      AlgorithmType.RSA_SHA256_PSS -> buildRSA(
        alias = alias,
        digest = DIGEST_SHA256,
        purpose = Purpose.SIGN,
        padding = SIGNATURE_PADDING_RSA_PSS,
        keySize = 2048,
        reqAuth = reqAuth,
        reqUnlocked = reqUnlocked,
        strongBox = strongBox
      )
      AlgorithmType.RSA_4096_SHA256 -> buildRSA(
        alias = alias,
        digest = DIGEST_SHA256,
        purpose = Purpose.SIGN,
        padding = SIGNATURE_PADDING_RSA_PKCS1,
        keySize = 4096,
        reqAuth = reqAuth,
        reqUnlocked = reqUnlocked,
        strongBox = false
      )
      AlgorithmType.RSA_4096_SHA256_PSS -> buildRSA(
        alias = alias,
        digest = DIGEST_SHA256,
        purpose = Purpose.SIGN,
        padding = SIGNATURE_PADDING_RSA_PSS,
        keySize = 4096,
        reqAuth = reqAuth,
        reqUnlocked = reqUnlocked,
        strongBox = false
      )
      else -> throw Exception("INVALID_ALGORITHM_TYPE")
    }

    kpg.generateKeyPair()

    return GenerateKeyPairResult.KEY_PAIR_GENERATED
  }

  private fun removeKeyStoreEntry(alias: String): Boolean {
    val ks = KeyStore.getInstance("AndroidKeyStore").apply {
      load(null)
    }
    if (ks.getEntry(alias, null) == null) return false

    ks.deleteEntry(alias)
    return true
  }

  private fun getAliases() = KeyStore.getInstance("AndroidKeyStore").apply {
    load(null)
  }.aliases().toList()

  private fun getPublicKey(alias: String): String? {
    val ks = getKeyStoreEntry(alias)
    if (ks !is KeyStore.PrivateKeyEntry) return null
    
    val publicKeyBytes: ByteArray = ks.certificate?.publicKey?.encoded ?: return null
    return Base64.encodeToString(publicKeyBytes, Base64.NO_WRAP)
  }

  private fun deriveSharedSecret(entry: KeyStore.PrivateKeyEntry, publicKey: String): ByteArray {
    val peerPublicKeyBytes = Base64.decode(publicKey, Base64.NO_WRAP)
    val peerPublicKeySpec = X509EncodedKeySpec(peerPublicKeyBytes)
    val peerPublicKey = KeyFactory
      .getInstance(KEY_ALGORITHM_EC)
      .generatePublic(peerPublicKeySpec)

    return KeyAgreement.getInstance("ECDH", "AndroidKeyStore").run {
      init(entry.privateKey)
      doPhase(peerPublicKey, true)
      generateSecret()
    }
  }

  private fun sign(alias: String, data: String, o: Map<String, Any?>, promise: Promise) {
    val entry = getKeyStoreEntry(alias)
    if (entry !is KeyStore.PrivateKeyEntry) {
      promise.resolve(null)
      return
    }

    val reqAuth = isKeyStoreRequireAuthentication(entry)

    val title = o["title"] as String
    val subtitle = o["subtitle"] as String
    val authMethod = AuthMethod.valueOf(o["authMethod"] as String)
    val algoType = AlgorithmType.valueOf(o["algoType"] as String)
    val algo = toAndroidAlgo(algoType)

    fun runSigning() {
      val signature: ByteArray = Signature.getInstance(algo).apply {
        initSign(entry.privateKey)
        update(data.toByteArray(Charsets.UTF_8))
      }.sign()
      promise.resolve(Base64.encodeToString(signature, Base64.NO_WRAP))
    }

    if (!reqAuth) {
      runSigning()
      return
    } else {
      showAuthPrompt(
        onSuccess = {
          runSigning()
        },
        onError = { error ->
          promise.reject("AUTH_FAILED", error, null)
        },
        title = title,
        subtitle = subtitle,
        authMethod = authMethod
      )
    }
  }

  private fun verify(alias: String, data: String, signature: String, o: Map<String, Any?>): Boolean? {
    val entry = getKeyStoreEntry(alias)
    if (entry !is KeyStore.PrivateKeyEntry) return null

    val algoType = AlgorithmType.valueOf(o["algoType"] as String)
    val algo = toAndroidAlgo(algoType)

    val valid: Boolean = Signature.getInstance(algo).apply {
      initVerify(entry.certificate)
      update(data.toByteArray(Charsets.UTF_8))
    }.verify(Base64.decode(signature, Base64.NO_WRAP))
    return valid
  }

  private fun encrypt(alias: String, data: String, o: Map<String, Any?>, promise: Promise) {
    val entry = getKeyStoreEntry(alias)
    if (entry !is KeyStore.PrivateKeyEntry) {
      promise.resolve(null)
      return
    }

    val reqAuth = isKeyStoreRequireAuthentication(entry)

    val title = o["title"] as String
    val subtitle = o["subtitle"] as String
    val authMethod = AuthMethod.valueOf(o["authMethod"] as String)
    val algoType = AlgorithmType.valueOf(o["algoType"] as String)
    val algo = toAndroidAlgo(algoType)
    val cipher = Cipher.getInstance(algo)

    fun runEncryption(cipher: Cipher) {
      when (algoType) {
        AlgorithmType.RSA_2048_OAEP_SHA1,
        AlgorithmType.RSA_4096_OAEP_SHA1 -> {
          val oaepSpec = getOaepSpec(algoType)
          cipher.init(Cipher.ENCRYPT_MODE, entry.certificate.publicKey, oaepSpec)
          val encrypted = cipher.doFinal(data.toByteArray(Charsets.UTF_8))
          promise.resolve(Base64.encodeToString(encrypted, Base64.NO_WRAP))
        }
        AlgorithmType.RSA_2048_PKCS1,
        AlgorithmType.RSA_4096_PKCS1 -> {
          cipher.init(Cipher.ENCRYPT_MODE, entry.certificate.publicKey)
          val encrypted = cipher.doFinal(data.toByteArray(Charsets.UTF_8))
          promise.resolve(Base64.encodeToString(encrypted, Base64.NO_WRAP))
        }
        AlgorithmType.ECIES_P256_AES256_GCM -> {
          val peerPublicKey = o["peerPublicKey"] as String
          val sharedSecret = deriveSharedSecret(entry, peerPublicKey)
          val aesKey = SecretKeySpec(hkdfSha256(sharedSecret, 32), "AES")
          cipher.init(Cipher.ENCRYPT_MODE, aesKey)
          val encrypted = cipher.doFinal(data.toByteArray(Charsets.UTF_8))
          val payload = cipher.iv + encrypted
          promise.resolve(Base64.encodeToString(payload, Base64.NO_WRAP))
        }
        AlgorithmType.ECIES_P256_CHACHA20_POLY1305 -> {
          val peerPublicKey = o["peerPublicKey"] as String
          val sharedSecret = deriveSharedSecret(entry, peerPublicKey)
          val chachaKey = SecretKeySpec(hkdfSha256(sharedSecret, 32), "ChaCha20")
          val nonce = ByteArray(12).also { SecureRandom().nextBytes(it) }
          cipher.init(Cipher.ENCRYPT_MODE, chachaKey, IvParameterSpec(nonce))
          val encrypted = cipher.doFinal(data.toByteArray(Charsets.UTF_8))
          val payload = nonce + encrypted
          promise.resolve(Base64.encodeToString(payload, Base64.NO_WRAP))
        }
        else -> {
          throw Exception("INVALID_ALGORITHM_TYPE")
        }
      }
    }

    val usesPublicKey = when (algoType) {
      AlgorithmType.RSA_2048_OAEP_SHA1,
      AlgorithmType.RSA_4096_OAEP_SHA1,
      AlgorithmType.RSA_2048_PKCS1,
      AlgorithmType.RSA_4096_PKCS1 -> true
      else -> false
    }

    if (!reqAuth || usesPublicKey) {
      runEncryption(cipher)
      return
    } else {
      showAuthPrompt(
        onSuccess = {
          runEncryption(cipher)
        },
        onError = { error ->
          promise.reject("AUTH_FAILED", error, null)
        },
        title = title,
        subtitle = subtitle,
        authMethod = authMethod
      )
    }
  }

  private fun decrypt(alias: String, data: String, o: Map<String, Any?>, promise: Promise) {
    val entry = getKeyStoreEntry(alias)
    if (entry !is KeyStore.PrivateKeyEntry) {
      promise.resolve(null)
      return
    }

    val reqAuth = isKeyStoreRequireAuthentication(entry)

    val title = o["title"] as String
    val subtitle = o["subtitle"] as String
    val authMethod = o["authMethod"] as String
    val algoType = AlgorithmType.valueOf(o["algoType"] as String)
    val algo = toAndroidAlgo(algoType)

    val cipher = Cipher.getInstance(algo)
    val ciphertext = Base64.decode(data, Base64.NO_WRAP)

    fun runDecryption(cipher: Cipher) {
      when (algoType) {
        AlgorithmType.RSA_2048_OAEP_SHA1,
        AlgorithmType.RSA_4096_OAEP_SHA1 -> {
          val oaepSpec = getOaepSpec(algoType)
          cipher.init(Cipher.DECRYPT_MODE, entry.privateKey, oaepSpec)
          val decrypted = cipher.doFinal(ciphertext)
          promise.resolve(String(decrypted, Charsets.UTF_8))
          return
        }
        AlgorithmType.RSA_2048_PKCS1,
        AlgorithmType.RSA_4096_PKCS1 -> {
          cipher.init(Cipher.DECRYPT_MODE, entry.privateKey)
          val decrypted = cipher.doFinal(ciphertext)
          promise.resolve(String(decrypted, Charsets.UTF_8))
          return
        }
        AlgorithmType.ECIES_P256_AES256_GCM -> {
          val peerPublicKey = o["peerPublicKey"] as String
          val sharedSecret = deriveSharedSecret(entry, peerPublicKey)
          val aesKey = SecretKeySpec(hkdfSha256(sharedSecret, 32), "AES")
          val iv = ciphertext.copyOfRange(0, 12)
          val encryptedPayload = ciphertext.copyOfRange(12, ciphertext.size)
          val gcmSpec = GCMParameterSpec(128, iv)
          cipher.init(Cipher.DECRYPT_MODE, aesKey, gcmSpec)
          val decrypted = cipher.doFinal(encryptedPayload)
          promise.resolve(String(decrypted, Charsets.UTF_8))
          return
        }
        AlgorithmType.ECIES_P256_CHACHA20_POLY1305 -> {
          val peerPublicKey = o["peerPublicKey"] as String
          val sharedSecret = deriveSharedSecret(entry, peerPublicKey)
          val chachaKey = SecretKeySpec(hkdfSha256(sharedSecret, 32), "ChaCha20")
          val nonce = ciphertext.copyOfRange(0, 12)
          val encryptedPayload = ciphertext.copyOfRange(12, ciphertext.size)
          cipher.init(Cipher.DECRYPT_MODE, chachaKey, IvParameterSpec(nonce))
          val decrypted = cipher.doFinal(encryptedPayload)
          promise.resolve(String(decrypted, Charsets.UTF_8))
          return
        }
        else -> {
          throw Exception("INVALID_ALGORITHM_TYPE")
        }
      }
    }
    
    if (!reqAuth) {
      runDecryption(cipher)
      return
    } else {
      showAuthPrompt(
        onSuccess = {
          runDecryption(cipher)
        },
        onError = { error ->
          promise.reject("AUTH_FAILED", error, null)
        },
        title = title,
        subtitle = subtitle,
        authMethod = when (authMethod) {
          "PASSCODE" -> AuthMethod.PASSCODE
          "PASSCODE_OR_BIOMETRIC" -> AuthMethod.PASSCODE_OR_BIOMETRIC
          else -> AuthMethod.PASSCODE_OR_BIOMETRIC
        }
      )
    }
  }

  override fun definition() = ModuleDefinition {
    Name("DeviceCrypto")

    Function("isAuthCheckAvailable") { ->
      isAuthCheckAvailable().name
    }

    Function("isStrongBoxAvailable") { ->
      return@Function isStrongBoxAvailable()
    }

    Function("isStrongBoxPostQuantumAvailable") { ->
      return@Function isStrongBoxPostQuantumAvailable()
    }

    Function("generateKeyPair") { alias: String, o: Map<String, Any?> ->
      generateKeyPair(alias, o).name
    }

    Function("removeKeyPair") { alias: String ->
      return@Function removeKeyStoreEntry(alias)
    }

    Function("aliases") {
      return@Function getAliases()
    }

    Function("getPublicKey") { alias: String ->
      return@Function getPublicKey(alias)
    }

    AsyncFunction("sign") { alias: String, data: String, o: Map<String, Any?>, promise: Promise ->
      return@AsyncFunction sign(alias, data, o, promise)
    }

    Function("verify") { alias: String, data: String, signature: String, o: Map<String, Any?> ->
      return@Function verify(alias, data, signature, o)
    }

    AsyncFunction("encrypt") { alias: String, data: String, o: Map<String, Any?>, promise: Promise ->
      return@AsyncFunction encrypt(alias, data, o, promise)
    }

    AsyncFunction("decrypt") { alias: String, data: String, o: Map<String, Any?>, promise: Promise ->
      return@AsyncFunction decrypt(alias, data, o, promise)
    }
  }
}
