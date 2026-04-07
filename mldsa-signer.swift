import CryptoKit
import Foundation
import Security

let serviceName = "com.mldsa.signer"

// Helper to base64 encode and wrap in PEM
func toPEM(der: Data, type: String) -> String {
    let base64 = der.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
    return "-----BEGIN \(type)-----\n\(base64)\n-----END \(type)-----"
}

// Helper to decode PEM and return DER data
func fromPEM(_ pem: String, type: String) throws -> Data {
    let lines = pem.components(separatedBy: .newlines)
    let base64Lines = lines.filter { line in
        !line.hasPrefix("-----BEGIN") && !line.hasPrefix("-----END") && !line.trimmingCharacters(in: .whitespaces).isEmpty
    }
    let base64String = base64Lines.joined()
    guard let der = Data(base64Encoded: base64String) else {
        throw NSError(domain: "mldsa", code: 2, userInfo: [NSLocalizedDescriptionKey: "Invalid Base64 in PEM"])
    }
    return der
}

// Helper to construct SubjectPublicKeyInfo for ML-DSA
func makeSubjectPublicKeyInfo(rawKey: Data, isAlgo87: Bool) -> Data {
    let oidBytes: [UInt8] = isAlgo87 ? 
        [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13] : // ML-DSA-87
        [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12]   // ML-DSA-65
    
    let algoId: [UInt8] = [0x30, 0x0B] + oidBytes
    
    let keyLen = rawKey.count
    var bitStringHeader: [UInt8] = [0x03]
    
    let totalLen = keyLen + 1
    if totalLen < 128 {
        bitStringHeader.append(UInt8(totalLen))
    } else if totalLen < 256 {
        bitStringHeader.append(0x81)
        bitStringHeader.append(UInt8(totalLen))
    } else {
        bitStringHeader.append(0x82)
        bitStringHeader.append(UInt8(totalLen >> 8))
        bitStringHeader.append(UInt8(totalLen & 0xFF))
    }
    bitStringHeader.append(0x00)
    
    let subjectPublicKey = bitStringHeader + rawKey
    let content = algoId + subjectPublicKey
    
    var seqHeader: [UInt8] = [0x30]
    let contentLen = content.count
    if contentLen < 128 {
        seqHeader.append(UInt8(contentLen))
    } else if contentLen < 256 {
        seqHeader.append(0x81)
        seqHeader.append(UInt8(contentLen))
    } else {
        seqHeader.append(0x82)
        seqHeader.append(UInt8(contentLen >> 8))
        seqHeader.append(UInt8(contentLen & 0xFF))
    }
    
    return Data(seqHeader + content)
}

// Helper to detect algorithm and extract raw public key from SPKI
func detectAlgorithmAndExtractKey(der: Data) throws -> (isAlgo87: Bool, rawKey: Data) {
    let oid65: [UInt8] = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12]
    let oid87: [UInt8] = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13]
    
    if der.contains(Data(oid65)) {
        guard der.count >= 1952 else {
            throw NSError(domain: "mldsa", code: 5, userInfo: [NSLocalizedDescriptionKey: "Invalid ML-DSA-65 public key size"])
        }
        let rawKey = der.subdata(in: der.count - 1952 ..< der.count)
        return (false, rawKey)
    } else if der.contains(Data(oid87)) {
        guard der.count >= 2592 else {
            throw NSError(domain: "mldsa", code: 5, userInfo: [NSLocalizedDescriptionKey: "Invalid ML-DSA-87 public key size"])
        }
        let rawKey = der.subdata(in: der.count - 2592 ..< der.count)
        return (true, rawKey)
    } else {
        throw NSError(domain: "mldsa", code: 4, userInfo: [NSLocalizedDescriptionKey: "Unsupported algorithm or invalid OID in public key"])
    }
}

// Keychain Helpers
func storeInKeychain(tag: String, data: Data) throws {
    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrAccount as String: tag,
        kSecAttrService as String: serviceName,
        kSecValueData as String: data
    ]
    
    let status = SecItemAdd(query as CFDictionary, nil)
    if status == errSecDuplicateItem {
        throw NSError(domain: "mldsa", code: 8, userInfo: [NSLocalizedDescriptionKey: "Key with tag '\(tag)' already exists in Keychain"])
    }
    guard status == errSecSuccess else {
        throw NSError(domain: "mldsa", code: Int(status), userInfo: [NSLocalizedDescriptionKey: "Failed to store in Keychain: \(status)"])
    }
}

func getFromKeychain(tag: String) throws -> Data {
    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrAccount as String: tag,
        kSecAttrService as String: serviceName,
        kSecReturnData as String: true
    ]
    
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    guard status == errSecSuccess else {
        throw NSError(domain: "mldsa", code: Int(status), userInfo: [NSLocalizedDescriptionKey: "Failed to find key in Keychain: \(status)"])
    }
    
    guard let data = item as? Data else {
        throw NSError(domain: "mldsa", code: 6, userInfo: [NSLocalizedDescriptionKey: "Invalid data returned from Keychain"])
    }
    return data
}

func deleteFromKeychain(tag: String) throws {
    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrAccount as String: tag,
        kSecAttrService as String: serviceName
    ]
    
    let status = SecItemDelete(query as CFDictionary)
    if status == errSecItemNotFound {
        throw NSError(domain: "mldsa", code: 7, userInfo: [NSLocalizedDescriptionKey: "Key with tag '\(tag)' not found in Keychain"])
    }
    guard status == errSecSuccess else {
        throw NSError(domain: "mldsa", code: Int(status), userInfo: [NSLocalizedDescriptionKey: "Failed to delete from Keychain: \(status)"])
    }
}

func usage() {
    print("Usage:")
    print("  mldsa-signer generate --tag <tag> [--algo <mldsa65|mldsa87>] [--no-auth]")
    print("  mldsa-signer export --tag <tag> --out <path> [--algo <mldsa65|mldsa87>]")
    print("  mldsa-signer sign --tag <tag> --data <path> --out <path> [--algo <mldsa65|mldsa87>]")
    print("  mldsa-signer verify --key <path> --data <path> --sig <path>")
    print("  mldsa-signer delete --tag <tag>")
}

func main() {
    let args = CommandLine.arguments
    guard args.count > 1 else {
        usage()
        exit(1)
    }
    
    let command = args[1]
    
    switch command {
    case "generate":
        handleGenerate(args: Array(args.dropFirst(2)))
    case "export":
        handleExport(args: Array(args.dropFirst(2)))
    case "sign":
        handleSign(args: Array(args.dropFirst(2)))
    case "verify":
        handleVerify(args: Array(args.dropFirst(2)))
    case "delete":
        handleDelete(args: Array(args.dropFirst(2)))
    default:
        print("Unknown command: \(command)")
        usage()
        exit(1)
    }
}

func handleGenerate(args: [String]) {
    var tag = ""
    var algo = "mldsa65"
    var requireAuth = true
    
    var i = 0
    while i < args.count {
        if args[i] == "--tag" && i + 1 < args.count {
            tag = args[i+1]
            i += 2
        } else if args[i] == "--algo" && i + 1 < args.count {
            algo = args[i+1]
            i += 2
        } else if args[i] == "--no-auth" {
            requireAuth = false
            i += 1
        } else {
            i += 1
        }
    }
    
    guard !tag.isEmpty else {
        print("Error: --tag is required")
        exit(1)
    }
    
    do {
        var wrappedKey: Data
        
        var error: Unmanaged<CFError>?
        guard let accessControl = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.userPresence, .privateKeyUsage],
            &error
        ) else {
            throw error!.takeRetainedValue()
        }
        
        if algo == "mldsa65" {
            let key = try requireAuth ? 
                SecureEnclave.MLDSA65.PrivateKey(accessControl: accessControl) :
                SecureEnclave.MLDSA65.PrivateKey()
            wrappedKey = key.dataRepresentation
        } else if algo == "mldsa87" {
            let key = try requireAuth ? 
                SecureEnclave.MLDSA87.PrivateKey(accessControl: accessControl) :
                SecureEnclave.MLDSA87.PrivateKey()
            wrappedKey = key.dataRepresentation
        } else {
            print("Error: Unsupported algorithm \(algo)")
            exit(1)
        }
        
        try storeInKeychain(tag: tag, data: wrappedKey)
        print("Generated \(algo.uppercased()) key in Secure Enclave and saved to Keychain with tag '\(tag)'")
        if requireAuth {
            print("Access control set: User presence (Touch ID or password) required for access.")
        }
    } catch {
        print("Error generating key: \(error)")
        exit(1)
    }
}

func handleExport(args: [String]) {
    var tag = ""
    var outPath = ""
    var algo = "mldsa65"
    
    var i = 0
    while i < args.count {
        if args[i] == "--tag" && i + 1 < args.count {
            tag = args[i+1]
            i += 2
        } else if args[i] == "--out" && i + 1 < args.count {
            outPath = args[i+1]
            i += 2
        } else if args[i] == "--algo" && i + 1 < args.count {
            algo = args[i+1]
            i += 2
        } else {
            i += 1
        }
    }
    
    guard !tag.isEmpty, !outPath.isEmpty else {
        print("Error: --tag and --out are required")
        exit(1)
    }
    
    do {
        let wrappedKey = try getFromKeychain(tag: tag)
        
        var pubKeyData: Data
        var isAlgo87 = false
        
        if algo == "mldsa65" {
            let key = try SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: wrappedKey)
            pubKeyData = key.publicKey.rawRepresentation
        } else if algo == "mldsa87" {
            let key = try SecureEnclave.MLDSA87.PrivateKey(dataRepresentation: wrappedKey)
            pubKeyData = key.publicKey.rawRepresentation
            isAlgo87 = true
        } else {
            print("Error: Unsupported algorithm \(algo)")
            exit(1)
        }
        
        let spki = makeSubjectPublicKeyInfo(rawKey: pubKeyData, isAlgo87: isAlgo87)
        let pem = toPEM(der: spki, type: "PUBLIC KEY")
        try pem.write(to: URL(fileURLWithPath: outPath), atomically: true, encoding: .utf8)
        print("Exported public key to \(outPath) in RFC 9881 format")
    } catch {
        print("Error exporting key: \(error)")
        exit(1)
    }
}

func handleSign(args: [String]) {
    var tag = ""
    var dataPath = ""
    var outPath = ""
    var algo = "mldsa65"
    
    var i = 0
    while i < args.count {
        if args[i] == "--tag" && i + 1 < args.count {
            tag = args[i+1]
            i += 2
        } else if args[i] == "--data" && i + 1 < args.count {
            dataPath = args[i+1]
            i += 2
        } else if args[i] == "--out" && i + 1 < args.count {
            outPath = args[i+1]
            i += 2
        } else if args[i] == "--algo" && i + 1 < args.count {
            algo = args[i+1]
            i += 2
        } else {
            i += 1
        }
    }
    
    guard !tag.isEmpty, !dataPath.isEmpty, !outPath.isEmpty else {
        print("Error: --tag, --data, and --out are required")
        exit(1)
    }
    
    do {
        let wrappedKey = try getFromKeychain(tag: tag)
        let dataToSign = try Data(contentsOf: URL(fileURLWithPath: dataPath))
        var signature: Data
        
        if algo == "mldsa65" {
            let key = try SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: wrappedKey)
            signature = try key.signature(for: dataToSign)
        } else if algo == "mldsa87" {
            let key = try SecureEnclave.MLDSA87.PrivateKey(dataRepresentation: wrappedKey)
            signature = try key.signature(for: dataToSign)
        } else {
            print("Error: Unsupported algorithm \(algo)")
            exit(1)
        }
        
        try signature.write(to: URL(fileURLWithPath: outPath))
        print("Signed data and saved signature to \(outPath)")
    } catch {
        print("Error signing: \(error)")
        exit(1)
    }
}

func handleVerify(args: [String]) {
    var keyPath = ""
    var dataPath = ""
    var sigPath = ""
    
    var i = 0
    while i < args.count {
        if args[i] == "--key" && i + 1 < args.count {
            keyPath = args[i+1]
            i += 2
        } else if args[i] == "--data" && i + 1 < args.count {
            dataPath = args[i+1]
            i += 2
        } else if args[i] == "--sig" && i + 1 < args.count {
            sigPath = args[i+1]
            i += 2
        } else {
            i += 1
        }
    }
    
    guard !keyPath.isEmpty, !dataPath.isEmpty, !sigPath.isEmpty else {
        print("Error: --key, --data, and --sig are required")
        exit(1)
    }
    
    do {
        let pemString = try String(contentsOf: URL(fileURLWithPath: keyPath), encoding: .utf8)
        let der = try fromPEM(pemString, type: "PUBLIC KEY")
        
        let (isAlgo87, rawKey) = try detectAlgorithmAndExtractKey(der: der)
        
        let dataToVerify = try Data(contentsOf: URL(fileURLWithPath: dataPath))
        let signature = try Data(contentsOf: URL(fileURLWithPath: sigPath))
        
        let expectedSigSize = isAlgo87 ? 4627 : 3309
        if signature.count != expectedSigSize {
            print("Signature verification failed: Invalid signature size.")
            print("Expected \(expectedSigSize) bytes for \(isAlgo87 ? "ML-DSA-87" : "ML-DSA-65"), but got \(signature.count) bytes.")
            exit(1)
        }
        
        var isValid = false
        
        if !isAlgo87 {
            let pubKey = try MLDSA65.PublicKey(rawRepresentation: rawKey)
            isValid = pubKey.isValidSignature(signature, for: dataToVerify)
        } else {
            let pubKey = try MLDSA87.PublicKey(rawRepresentation: rawKey)
            isValid = pubKey.isValidSignature(signature, for: dataToVerify)
        }
        
        if isValid {
            print("Signature is VALID")
        } else {
            print("Signature is INVALID: The signature does not match the data or the public key.")
            exit(1)
        }
    } catch {
        print("Error verifying: \(error)")
        exit(1)
    }
}

func handleDelete(args: [String]) {
    var tag = ""
    
    var i = 0
    while i < args.count {
        if args[i] == "--tag" && i + 1 < args.count {
            tag = args[i+1]
            i += 2
        } else {
            i += 1
        }
    }
    
    guard !tag.isEmpty else {
        print("Error: --tag is required")
        exit(1)
    }
    
    do {
        try deleteFromKeychain(tag: tag)
        print("Deleted key with tag '\(tag)' from Keychain")
    } catch {
        print("Error deleting key: \(error)")
        exit(1)
    }
}

main()
