import Foundation
import Security

/// Converts ANSI x9.62 EC point to P-256 SPKI DER format.
func x962ECPointToP256SPKI(_ publicKey: SecKey) -> Data? {
  var error: Unmanaged<CFError>?
  guard let raw = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else {
    return nil
  }

  guard raw.count == 65 else { return nil }
  let prefix = Data([
    0x30, 0x59,
    0x30, 0x13,
    0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
    0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07,
    0x03, 0x42, 0x00,
  ])
  return prefix + raw
}

/// Converts PKCS#1 RSA public key bytes to SPKI DER format.
func rsaPKCS1ToSPKI(_ publicKey: SecKey) -> Data? {
  guard let pkcs1 = SecKeyCopyExternalRepresentation(publicKey, nil) as Data? else {
    return nil
  }

  // rsaEncryption OID: 1.2.840.113549.1.1.1 with NULL params
  let algorithmIdentifier = Data([
    0x30, 0x0D,
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01,
    0x05, 0x00,
  ])

  let bitStringPayload = Data([0x00]) + pkcs1
  guard let bitString = asn1Wrap(tag: 0x03, content: bitStringPayload) else {
    return nil
  }

  return asn1Wrap(tag: 0x30, content: algorithmIdentifier + bitString)
}

/// Wraps ASN.1 content with a tag and length.
func asn1Wrap(tag: UInt8, content: Data) -> Data? {
  guard let length = asn1Length(content.count) else {
    return nil
  }
  return Data([tag]) + length + content
}

/// Converts a length to ASN.1 length format.
func asn1Length(_ length: Int) -> Data? {
  if length < 0x80 {
    return Data([UInt8(length)])
  }

  var value = length
  var bytes: [UInt8] = []
  while value > 0 {
    bytes.insert(UInt8(value & 0xff), at: 0)
    value >>= 8
  }

  guard bytes.count <= 4 else {
    return nil
  }

  return Data([0x80 | UInt8(bytes.count)]) + Data(bytes)
}

/// Represents a stored ML-DSA key.
struct MLDSAStoredKey {
  let algorithm: AlgorithmType
  let publicKey: Data
  let privateBlob: Data

  var parameterSet: UInt8 {
    algorithm == .ML_DSA_87 ? 87 : 65
  }

  init?(algorithm: AlgorithmType, publicKey: Data, privateBlob: Data) {
    switch algorithm {
      case .ML_DSA_65:
        guard publicKey.count == 1952 else { return nil }
      case .ML_DSA_87:
        guard publicKey.count == 2592 else { return nil }
      default:
        return nil
    }
    guard !privateBlob.isEmpty else { return nil }
    self.algorithm = algorithm
    self.publicKey = publicKey
    self.privateBlob = privateBlob
  }

  init?(encoded data: Data) {
    guard data.count > 11, data.prefix(5) == Data("MLDSA".utf8), data[5] == 1 else {
      return nil
    }

    let algorithm: AlgorithmType
    switch data[6] {
      case 65:
        algorithm = .ML_DSA_65
      case 87:
        algorithm = .ML_DSA_87
      default:
        return nil
    }

    // Bytes 7...10 are the public key size, highest byte first.
    let publicLength = (Int(data[7]) << 24) | (Int(data[8]) << 16) | (Int(data[9]) << 8) | Int(data[10])
    let publicEnd = 11 + publicLength
    guard publicLength > 0, publicEnd < data.count else { return nil }

    self.init(
      algorithm: algorithm,
      publicKey: data.subdata(in: 11..<publicEnd),
      privateBlob: data.subdata(in: publicEnd..<data.count)
    )
  }

  func encoded() -> Data {
    var data = Data("MLDSA".utf8)
    data.append(1)
    data.append(parameterSet)
    // Store the public key size in 4 bytes, highest byte first.
    data.append(UInt8((publicKey.count >> 24) & 0xff))
    data.append(UInt8((publicKey.count >> 16) & 0xff))
    data.append(UInt8((publicKey.count >> 8) & 0xff))
    data.append(UInt8(publicKey.count & 0xff))
    data.append(publicKey)
    data.append(privateBlob)
    return data
  }
}

/// Wraps a raw FIPS 204 ML-DSA public key as X.509 SubjectPublicKeyInfo.
/// Parameter set 65 is ML-DSA-65 (1952 bytes); 87 is ML-DSA-87 (2592 bytes).
func mlDsaPublicKeyToSPKI(_ rawPublicKey: Data, parameterSet: UInt8) -> Data? {
  let oid: Data
  switch parameterSet {
  case 65:
    guard rawPublicKey.count == 1952 else { return nil }
    // 2.16.840.1.101.3.4.3.18
    oid = Data([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12])
  case 87:
    guard rawPublicKey.count == 2592 else { return nil }
    // 2.16.840.1.101.3.4.3.19
    oid = Data([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13])
  default:
    return nil
  }

  guard
    let algorithmIdentifier = asn1Wrap(tag: 0x30, content: oid),
    let bitString = asn1Wrap(tag: 0x03, content: Data([0x00]) + rawPublicKey)
  else {
    return nil
  }

  return asn1Wrap(tag: 0x30, content: algorithmIdentifier + bitString)
}

/// Converts P-256 SPKI DER format to ANSI x9.62 EC point format.
func spkiP256ToX962(_ spki: Data) -> Data? {
  let prefix = Data([
    0x30, 0x59,
    0x30, 0x13,
    0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
    0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07,
    0x03, 0x42, 0x00,
  ])
  guard spki.count == prefix.count + 65 else { return nil }
  guard spki.starts(with: prefix) else { return nil }
  return spki.suffix(65)
}

