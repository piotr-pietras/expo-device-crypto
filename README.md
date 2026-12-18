## `expo-device-crypto`

🔒 Hardware-backed signatures and encryption for Expo and React Native, using the [Android Keystore](https://developer.android.com/privacy-and-security/keystore)/[StrongBox](https://developer.android.com/privacy-and-security/keystore#StrongBoxKeyMint) and the Apple [Secure Enclave](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave)/[Keychain](https://developer.apple.com/documentation/security/keychain-services).

It also supports post-quantum signatures (PQC) with [ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) (FIPS 204, formerly CRYSTALS-Dilithium), stored in the same hardware-backed keystores on Android 17+ and iOS 26+.

## Installation

```bash
npx expo install expo-device-crypto
```

If you want to allow Face ID on iOS, add this to your app config:

```json
{
  "expo": {
    "ios": {
      "infoPlist": {
        "NSFaceIDUsageDescription": "We use Face ID to protect your cryptographic keys."
      }
    }
  }
}
```

## Supported Algorithms

<table>
  <thead>
    <tr>
      <th width="50%">✍️ Signature Algorithms</th>
      <th width="50%">🔐 Encryption Algorithms</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td>
        <code>ML_DSA_65</code><strong><em> (🧬post-quantum)</em></strong><br>
        <strong>Parameter set:</strong> ML-DSA-65<br>
        <strong>Security:</strong> NIST category 3<br>
        <strong>Standard:</strong> FIPS 204<br>
        <strong>Requires:</strong> 🤖 Android 17+ (API 37), 🍏 iOS 26+<br>
        <a href="https://github.com/piotr-pietras/expo-device-crypto/blob/master/examples/ml_dsa.ts">💡see simple usage</a>
      </td>
      <td>
        <code>ECIES_P256_AES256_GCM</code><br>
        <strong>Curve:</strong> P-256 (secp256r1)<br>
        <strong>Symmetric cipher:</strong> AES-256-GCM<br>
        <strong>Key derivation:</strong> HKDF-SHA256 (zero salt, 32-byte key from ECDH shared secret)<br>
        <a href="https://github.com/piotr-pietras/expo-device-crypto/blob/master/examples/ecies.ts">💡see simple usage</a>
      </td>
    </tr>
    <tr>
      <td>
        <code>ML_DSA_87</code><strong><em> (🧬post-quantum)</em></strong><br>
        <strong>Parameter set:</strong> ML-DSA-87<br>
        <strong>Security:</strong> NIST category 5<br>
        <strong>Standard:</strong> FIPS 204<br>
        <strong>Requires:</strong> 🤖 Android 17+ (API 37), 🍏 iOS 26+
      </td>
      <td>
        <code>ECIES_P256_CHACHA20_POLY1305</code><br>
        <strong>Curve:</strong> P-256 (secp256r1)<br>
        <strong>Symmetric cipher:</strong> ChaCha20-Poly1305<br>
        <strong>Key derivation:</strong> HKDF-SHA256 (zero salt, 32-byte key from ECDH shared secret)<br>
      </td>
    </tr>
    <tr>
      <td>
        <code>ECDSA_SECP256R1_SHA256</code><br>
        <strong>Curve:</strong> P-256 / secp256r1<br>
        <strong>Hash:</strong> SHA-256
      </td>
      <td>
        <code>RSA_2048_OAEP_SHA1</code><br>
        <strong>Key size:</strong> 2048 bits<br>
        <strong>Padding:</strong> OAEP with SHA-1 and MGF1
      </td>
    </tr>
    <tr>
      <td>
        <code>RSA_SHA256</code><br>
        <strong>Key size:</strong> 2048 bits<br>
        <strong>Padding:</strong> PKCS#1 v1.5<br>
        <strong>Hash:</strong> SHA-256
      </td>
      <td>
        <code>RSA_2048_PKCS1</code><br>
        <strong>Key size:</strong> 2048 bits<br>
        <strong>Padding:</strong> PKCS#1 v1.5
      </td>
    </tr>
    <tr>
      <td>
        <code>RSA_SHA256_PSS</code><br>
        <strong>Key size:</strong> 2048 bits<br>
        <strong>Padding:</strong> RSA-PSS (MGF1)<br>
        <strong>Hash:</strong> SHA-256
      </td>
      <td>
        <code>RSA_4096_OAEP_SHA1</code><br>
        <strong>Key size:</strong> 4096 bits<br>
        <strong>Padding:</strong> OAEP with SHA-1 and MGF1
      </td>
    </tr>
    <tr>
      <td>
        <code>RSA_4096_SHA256</code><br>
        <strong>Key size:</strong> 4096 bits<br>
        <strong>Padding:</strong> PKCS#1 v1.5<br>
        <strong>Hash:</strong> SHA-256
      </td>
      <td>
        <code>RSA_4096_PKCS1</code><br>
        <strong>Key size:</strong> 4096 bits<br>
        <strong>Padding:</strong> PKCS#1 v1.5
      </td>
    </tr>
    <tr>
      <td>
        <code>RSA_4096_SHA256_PSS</code><br>
        <strong>Key size:</strong> 4096 bits<br>
        <strong>Padding:</strong> RSA-PSS (MGF1)<br>
        <strong>Hash:</strong> SHA-256
      </td>
      <td></td>
    </tr>

  </tbody>
</table>

## Example

### RSA with Biometric

```ts
import DeviceCrypto, {
  AuthCheckResult,
  AuthMethod,
  EncryptionAlgorithm,
  GenerateKeyPairResult,
} from "expo-device-crypto";

const alias = "user-encryption-key";
const dataToEncrypt = "Sensitive data";
const algorithmType = EncryptionAlgorithm.RSA_2048_PKCS1;
const authMethod = AuthMethod.PASSCODE_OR_BIOMETRIC;

// 1) Ensure device authentication is configured (passcode at minimum)
const authStatus = DeviceCrypto.isAuthCheckAvailable();
if (authStatus !== AuthCheckResult.AVAILABLE) {
  throw new Error(`Authentication unavailable: ${authStatus}`);
}

// 2) Generate an auth-protected RSA key pair
const result = await DeviceCrypto.generateKeyPair(alias, {
  algorithmType,
  requireAuthentication: true,
  authMethod, // iOS: defined at key generation;
});

if (result === GenerateKeyPairResult.NOT_AVAILABLE) {
  throw new Error("Features are not supported by this device");
}

// 3) Optional: retrieve/share public key with backend
const publicKeyPem = DeviceCrypto.getPublicKey(alias);

// 4) Encrypt with public key
const encrypted = await DeviceCrypto.encrypt(alias, dataToEncrypt, {
  algorithmType,
});

// 5) Decrypt with private key
// Note: Data to decrypt must be in Base64 format.
// Note: This function should display the system user authentication prompt.
const decrypted = await DeviceCrypto.decrypt(alias, encrypted, {
  algorithmType,
  authMethod, // Android: defined when decrypting
});
```

> [!WARNING]
> Because iOS Keychain/Secure Enclave binds authentication policy to key creation, `authMethod` must be set in `generateKeyPair`. On Android Keystore, authentication is applied at key usage time, so `authMethod` is provided in operations like `sign` and `decrypt`.

> [!TIP]
> ### 📚💡📦  More examples
>
> Looking for more examples? Browse the **[`examples directory`](https://github.com/piotr-pietras/expo-device-crypto/tree/master/examples)** for additional usage patterns (ECIES, signing, encryption, and more).

## Methods

- `isAuthCheckAvailable(): AuthCheckResult`
  - Returns device authentication availability (`AVAILABLE`, `NO_HARDWARE`, `UNAVAILABLE`).

- `generateKeyPair(alias: string, options?: GenerateKeyPairOptions): Promise<GenerateKeyPairResult>`
  - Creates a key pair for `alias` if it does not exist.
  - Defaults: `requireAuthentication = false`, `authMethod = PASSCODE_OR_BIOMETRIC`.

- `getPublicKey(alias: string, options?: GetPublicKeyOptions): string | null`
  - Returns public key in PEM format (or `null` if alias not found).
  - Defaults: `format = "PEM"`.

- `removeKeyPair(alias: string): boolean`
  - Removes the key pair for the alias.

- `aliases(): string[]`
  - Lists stored key aliases.

- `sign(alias: string, data: string, options?: SignOptions): Promise<string | null>`
  - Signs UTF-8 `data` with private key.
  - Defaults: `algorithmType = ECDSA_SECP256R1_SHA256`, `promptTitle = "Unlock"`, `promptSubtitle = "Enter your PIN to continue"`, `authMethod = PASSCODE_OR_BIOMETRIC`.

- `verify(alias: string, data: string, signature: string, options?: VerifyOptions): Promise<boolean | null>`
  - Verifies signature for UTF-8 `data`.
  - Signature must be in Base64 format.
  - Default: `algorithmType = ECDSA_SECP256R1_SHA256`.

- `encrypt(alias: string, data: string, options?: EncryptOptions): Promise<string | null>`
  - Encrypts UTF-8 `data` with public key.
  - Default: `algorithmType = RSA_2048_PKCS1`.
  - For `algorithmType = ECIES_P256_AES256_GCM` or `ECIES_P256_CHACHA20_POLY1305`, `peerPublicKey` is required in `options`.

- `decrypt(alias: string, data: string, options?: DecryptOptions): Promise<string | null>`
  - Decrypts Base64 `data` with private key.
  - Defaults: `algorithmType = RSA_2048_PKCS1`, `promptTitle = "Unlock"`, `promptSubtitle = "Enter your PIN to continue"`, `authMethod = PASSCODE_OR_BIOMETRIC`.
  - For `algorithmType = ECIES_P256_AES256_GCM` or `ECIES_P256_CHACHA20_POLY1305`, `peerPublicKey` is required in `options`.

**Android only methods**

- `isStrongBoxAvailable(): boolean`
  - Returns `true` if StrongBox Keystore is supported on the device.

- `isStrongBoxPostQuantumAvailable(): boolean`
  - Returns `true` if StrongBox Keystore supports post-quantum algorithms (ML-DSA) on the device.

## Important

### 🤖 Android min version requirements

`generateKeyPair` returns `NOT_AVAILABLE` when the device is older than the Keystore APIs that generation uses:

- `ML_DSA_65` and `ML_DSA_87` need Android 17 (API 37) and a Trusted Execution Environment running KeyMint 5 or later (`PackageManager.FEATURE_HARDWARE_KEYSTORE` >= 500). An Android Virtual Device, even with an Android 17 system image, may not implement KeyMint 5, so test ML-DSA on a physical device.
- Every other algorithm needs Android 11 (API 30). That covers `setUnlockedDeviceRequired`, `setIsStrongBoxBacked`, and `setUserAuthenticationParameters`. ECIES needs Android 12 (API 31) because it uses `PURPOSE_AGREE_KEY`.

### 🤖 Enable Strong Box on Android

Use `preferStrongBox: true` when generating a key pair to request [StrongBox-backed](https://developer.android.com/privacy-and-security/keystore#StrongBoxKeyMint) key storage when the device supports it. For post-quantum algorithms, check StrongBox with `isStrongBoxPostQuantumAvailable()` instead of `isStrongBoxAvailable()`.

```ts
import DeviceCrypto, { SigningAlgorithm } from "expo-device-crypto";

const alias = "user-signing-key";

// Optional: check availability first.
const hasStrongBox = DeviceCrypto.isStrongBoxAvailable();
// for post quantum use DeviceCrypto.isStrongBoxPostQuantumAvailable()

await DeviceCrypto.generateKeyPair(alias, {
  algorithmType: SigningAlgorithm.ECDSA_SECP256R1_SHA256,
  preferStrongBox: true,
});
```

If StrongBox is not available, Android falls back to the Trusted Execution Environment (TEE).

RSA-4096 is always stored in the TEE. [StrongBox only supports RSA 2048](https://developer.android.com/privacy-and-security/keystore?hl=pl#StrongBoxKeyMint), so `preferStrongBox` is ignored for `RSA_4096_PKCS1`, `RSA_4096_OAEP_SHA1`, `RSA_4096_SHA256`, and `RSA_4096_SHA256_PSS`.

### 🍏 Secure Enclave support on iOS

On iOS, EC keys and ML-DSA (`ML_DSA_65`, `ML_DSA_87`) use the [Secure Enclave](https://developer.apple.com/documentation/security/ksecattrtokenidsecureenclave?utm_source=chatgpt.com#Discussion). Only RSA private-key operations are software-backed, handled by Apple’s system cryptographic services, which still provide strong isolation and protection.

### 🎛 ECIES - EC encryption schema

For library purposes, ECIES is referred to as an encryption algorithm for simplification, even though it is technically a broader encryption scheme.
