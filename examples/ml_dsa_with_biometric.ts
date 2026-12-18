import DeviceCrypto, {
  AuthCheckResult,
  AuthMethod,
  GenerateKeyPairResult,
  SigningAlgorithm,
} from "expo-device-crypto";

const alias = "user-signing-key";
const payload = "Sign this challenge payload";
const algorithmType = SigningAlgorithm.ML_DSA_65;
const authMethod = AuthMethod.PASSCODE_OR_BIOMETRIC;

// ML_DSA_87 uses the same calls with SigningAlgorithm.ML_DSA_87.

// 1) Ensure device authentication is configured (passcode at minimum)
const authStatus = DeviceCrypto.isAuthCheckAvailable();
if (authStatus !== AuthCheckResult.AVAILABLE) {
  throw new Error(`Authentication unavailable: ${authStatus}`);
}

// 2) Generate an auth-protected ML-DSA key pair
const result = await DeviceCrypto.generateKeyPair(alias, {
  requireAuthentication: true,
  authMethod, // iOS: defined at key generation;
  algorithmType,
});

if (result === GenerateKeyPairResult.NOT_AVAILABLE) {
  throw new Error("Features are not supported by this device");
}

// 3) Optional: share public key with backend
const publicKeyPem = DeviceCrypto.getPublicKey(alias);

// 4) Sign with private key
// Note: The data to sign must be in UTF-8 format.
// Note: This function should display the system user authentication prompt.
const signature = await DeviceCrypto.sign(alias, payload, {
  algorithmType,
  authMethod, // Android: defined when signing
});

// 5) Verify locally (usually done server-side with stored public key)
const isValid = await DeviceCrypto.verify(alias, payload, signature ?? "", {
  algorithmType,
});
