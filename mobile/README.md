# Mobile signing bridge

The optional UniFFI bridge lets Swift and Kotlin apps sign checkpoint and attestation Protobuf payloads with native platform keys. The private key remains behind the native `NativePrivateKey` callback; Rust validates the returned public key and signature before encoding a request body. The generated bindings are checked in under `generated/`.

## Regenerate bindings

With the stable Rust toolchain:

```sh
cargo build --features mobile-bindings --lib
cargo run --features mobile-bindings --bin uniffi-bindgen -- generate \
  --library target/debug/libchalotrace.so \
  --language kotlin --out-dir mobile/generated/kotlin --no-format
cargo run --features mobile-bindings --bin uniffi-bindgen -- generate \
  --library target/debug/libchalotrace.so \
  --language swift --out-dir mobile/generated/swift --no-format
```

Generate the host library for metadata and compile the Rust `cdylib` for each mobile target using that target's Rust toolchain and native linker. Android apps package the generated `.so` per ABI and the Kotlin bindings with JNA. iOS apps link the Rust library and include the Swift binding, FFI header, and module map. Keep generated files in sync with the Rust API and `proto/ledger.proto`.

## iOS Keychain adapter

[`ios/KeychainEd25519Signer.swift`](ios/KeychainEd25519Signer.swift) stores an Ed25519 seed as a device-only Keychain item and signs through CryptoKit. Ed25519 private material is retrieved into app memory for CryptoKit operations; Apple's Secure Enclave does not provide this Ed25519 key type. Treat this as Keychain-protected storage, not a non-exportable hardware key.

## Android Keystore adapter

[`android/AndroidKeyStoreSigner.kt`](android/AndroidKeyStoreSigner.kt) requests an Ed25519 key from Android Keystore and signs without exporting its private key. It requires Android 13 / API 33 or later and fails closed if the provider does not support Ed25519. Whether a device backs the key with a TEE or secure element is device-dependent; deployments requiring hardware backing must inspect and enforce the device's key security level before enrollment.

Neither sample silently falls back to writing private-key files. Production apps must handle user authentication, app/device migration, key loss and revocation according to their threat model.

## Use

Implement generated `NativePrivateKey` using the platform adapter and pass it to generated `MobileClient(baseUrl, nativeSigner)`. `prepareCheckpoint` and `prepareAttestation` return Protobuf-encoded byte arrays. Submit those bytes to the documented endpoints with `Content-Type: application/x-protobuf`; use the native networking stack for retries and offline queues.

```kotlin
import org.chalotrace.mobile.AndroidKeyStoreSigner
import uniffi.chalotrace.MobileClient

val signer = AndroidKeyStoreSigner("chalotrace-producer")
val client = MobileClient("https://ledger.example", signer)
val protobufBody = client.prepareCheckpoint(
    "honey-2026-001",
    0,
    "",
    "harvest",
    "Central Province, Zambia",
    System.currentTimeMillis() / 1000,
)
// POST protobufBody to /api/v1/events with application/x-protobuf.
```

```swift
import chalotrace
import Foundation

let signer = try KeychainEd25519Signer(account: "producer")
let client = try MobileClient(baseUrl: "https://ledger.example", nativeSigner: signer)
let protobufBody = try client.prepareCheckpoint(
    batchId: "honey-2026-001",
    sequence: 0,
    previousHash: "",
    eventType: "harvest",
    location: "Central Province, Zambia",
    occurredAtUnix: Int64(Date().timeIntervalSince1970)
)
// POST protobufBody to /api/v1/events with application/x-protobuf.
```

Call signing and Keychain/Keystore operations off the UI thread. The Rust bridge is synchronous by design; the native app owns network transport and offline queue persistence.

The native signer API is validated by Rust unit tests, but these platform adapters still require signing/enrollment tests on the supported iOS and Android device matrix before deployment.
