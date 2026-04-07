# ML-DSA Secure Enclave Signer

A macOS command-line application to sign and verify blobs with ML-DSA-65 or ML-DSA-87 keys managed by the Secure Enclave, using Apple's CryptoKit framework.

## Prerequisites
- **macOS 26.0 or newer**: The ML-DSA APIs in CryptoKit are only available starting with this version.
- **Swift 6.0 or newer**: To compile the source code.

## Compilation
To compile the application, you need to target macOS 26.0 explicitly. Run the following command in the project directory:

```bash
swiftc -target arm64-apple-macosx26.0 mldsa-signer.swift -o mldsa-signer
```

## Usage

### 1. Generate a Key
Generate an ML-DSA-65 or ML-DSA-87 key in the Secure Enclave. The wrapped key reference is stored in the macOS Keychain.
```bash
./mldsa-signer generate --tag <tag> [--algo <mldsa65|mldsa87>] [--no-auth]
```
*   `--algo`: Default is `mldsa65`.
*   `--no-auth`: By default, the tool requires user authentication (Touch ID or password) every time the key is accessed. Use this flag to disable that requirement.

### 2. Export Public Key
Export the public key in RFC 9881 format (SubjectPublicKeyInfo in PEM).
```bash
./mldsa-signer export --tag <tag> --out key.pub [--algo <mldsa65|mldsa87>]
```

### 3. Sign a Blob
Sign a file using the private key referenced by the tag.
```bash
./mldsa-signer sign --tag <tag> --data file.txt --out file.sig [--algo <mldsa65|mldsa87>]
```

### 4. Verify a Signature
Verify a signature using the public key. The tool automatically detects the algorithm from the public key.
```bash
./mldsa-signer verify --key key.pub --data file.txt --sig file.sig
```

### 5. Delete a Key
Delete the key reference from the Keychain.
```bash
./mldsa-signer delete --tag <tag>
```

## RFC 9881 Compliance
The tool complies with RFC 9881 for the public key:
- **Public Key**: Saved as a `SubjectPublicKeyInfo` structure, encoded in PEM format.

The private key is managed by the Secure Enclave and never exported.
