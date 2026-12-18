import DeviceCrypto, {
  GenerateKeyPairResult,
  SigningAlgorithm,
} from "expo-device-crypto";

const alias = "user-signing-key";
const payload = "Sign this challenge payload";
const algorithmType = SigningAlgorithm.ML_DSA_65;

// ML_DSA_87 uses the same calls with SigningAlgorithm.ML_DSA_87.

// 1) Generate an ML-DSA key pair
const result = await DeviceCrypto.generateKeyPair(alias, {
  algorithmType,
});

if (result === GenerateKeyPairResult.NOT_AVAILABLE) {
  throw new Error("Features are not supported by this device");
}

// 2) Optional: share public key with backend
const publicKeyPem = DeviceCrypto.getPublicKey(alias);

// 3) Sign with private key
// Note: The data to sign must be in UTF-8 format.
const signature = await DeviceCrypto.sign(alias, payload, {
  algorithmType,
});

// 4) Verify locally (usually done server-side with stored public key)
const isValid = await DeviceCrypto.verify(alias, payload, signature ?? "", {
  algorithmType,
});
