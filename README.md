# xsigner

Rust library for iOS and macOS application signing, iOS provisioning, Apple authentication and package handling. XAppStudio provides the GUI and CLI.

For App Store Connect development signing, open a `DevelopmentKey` in the private data directory with the issuer UUID. Keep it open through provisioning. Use `identity` to match returned certificates and `request` to create a CSR if needed. The key stays on disk for reuse. XAppStudio handles API requests and device registration.

Use stable Rust on Windows or Linux. Run cargo fetch --locked and cargo test --locked --offline. Keep the patched dependencies in toolchain/vendor with this crate.

## macOS application signing

Sign a staged application with a `Contents/Info.plist` and a Mach-O executable in `Contents/MacOS`. Use `sign_macos_app` before publishing. The function signs nested code before the enclosing bundle and verifies local signature integrity. Both ARM64 and x86_64 slices of a universal binary are signed in the same operation.

```rust
use std::path::Path;
use xsigner::{MacSigningOptions, archive_macos_app, sign_macos_app, verify_macos_app};

fn main() -> anyhow::Result<()> {
    let app = Path::new("Stage/Example.app");
    sign_macos_app(app, &MacSigningOptions {
        entitlements: Some(Path::new("Example.entitlements")),
        hardened_runtime: true,
        ..Default::default()
    })?;
    verify_macos_app(app)?;
    archive_macos_app(app, Path::new("Example.zip"))?;
    Ok(())
}
```

Supply a `CertificateIdentity` through `identity` for certificate signing. The certificate must be a compatible Mac development, Developer ID Application or local code signing certificate. The private key must match. The default identity selection requests ad hoc signing. Set `secure_timestamp` to contact Apple's timestamp service when using a certificate. Leave it disabled for offline signing.

Use `nested_entitlements` to supply a plist dictionary for an executable identified by its application-relative path. Supply a Mac profile through `provisioning_profile` if the app requires it. The signer validates the profile CMS, Apple provisioning signer certificate, expiration, application identifier, authorized leaf certificate and relevant requested entitlements. It embeds the Mac profile in `Contents/embedded.provisionprofile`. The signer also checks profiles already embedded in nested desktop bundles. Keychain access groups and `group.`-prefixed application groups require a matching Mac provisioning profile. Unprovisioned application groups require the signing Apple developer team's identifier as their prefix. See [Apple's provisioning profile technical note](https://developer.apple.com/documentation/technotes/tn3125-inside-code-signing-provisioning-profiles) and [macOS app group guidance](https://developer.apple.com/documentation/xcode/accessing-app-group-containers).

The verification checks Mach-O page digests, code directories, CMS signatures, Info.plist and CodeResources digests, nested code references, sealed resources and additional resource files. CMS signing preserves the original certificate DER and its issuer signature. Non-Apple designated requirements hash the original DER of the selected certificate in the signing chain, so nested code seals reference the same identity as the CMS. The verifier rejects malformed signature load-command ranges, SuperBlob indexes and code directory digest bounds. The application executable must be an ARM64 or x86_64 macOS Mach-O executable. Supported nested Mach-O types include executables, dynamic libraries and bundles. The check is local. Verify Apple trust, Gatekeeper policy, entitlement authorization and runtime loading on macOS with `codesign --verify --deep --strict`. Discard a staging directory if signing fails. The application owns atomic publication and unsigned output selection.

Use `archive_macos_app` to export a staged desktop bundle after signing or to archive an explicitly unsigned app. The ZIP contains the top-level `.app`, Unix executable modes for Mach-O files, executable scripts on Unix, and relative symbolic link entries. Stage versioned frameworks on a filesystem that supports symbolic links. The writer rejects escaping or dangling links and publishes to a new destination only. Use a ZIP extractor on macOS that preserves Unix permissions and symbolic links.

Run the offline desktop signer regression tests with `cargo test --locked --offline --lib macos::tests`. They use synthetic Mach-O files and a generated local test identity. Successful checks establish local signing and verification behavior. Apple-issued certificates, valid Mac provisioning profiles and macOS runtime acceptance require separate validation.

<details>
<summary>MIT license for the Omnisette provisioning code</summary>

The following license applies to the sideload code in `toolchain/vendor/omnisette`.

```text
MIT License

Copyright (c) 2026 kt3k

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

</details>
