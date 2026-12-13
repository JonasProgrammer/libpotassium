<img src="docs/img/libpotassium-banana-flame.svg" width="64"  height="64" style="float:left; max-height: max(2em, 64px); margin-right: 1em; max-width: 64px;" alt="libpotassium Banana Flame">

# libpotassium

libpotassium is an opinionated C++ wrapper for [libsodium](https://libsodium.org).

Reference docs:
- [master](https://jonasprogrammer.github.io/libpotassium/api/master/index.html)

## Mapping libsodium APIs

For a supported libsodium family named `crypto_x_*`, import `potassium.x` and use the `potassium::x` namespace.
For example, `crypto_box_*` and `crypto_secretbox_*` map to `potassium.box` and `potassium.secretbox`, respectively.
Import `potassium` for the public API of the main library.
See the [libsodium coverage comparison](COMPARISON.md) for support by operation, gaps, and deliberate API differences.

| Libsodium family                                                   | libpotassium mapping                                                                                                                                                |
|--------------------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `crypto_box_*` | `potassium.box` supports random and seeded key pairs, direct and precomputed combined and detached encryption, and anonymous sealed boxes with both Box algorithms. |
| `crypto_sign_*` | `potassium.sign` provides Ed25519 key operations, signed messages, detached signatures, and multipart Ed25519ph with reusable state. |
| `crypto_kem_*` | `potassium.kem` provides X-Wing key generation, encapsulation and decapsulation, with guarded shared secrets. |
| `crypto_scalarmult_curve25519_*` | `potassium.dh` provides raw X25519 agreement and public-key derivation. |
| `crypto_kdf_hkdf_*` | `potassium.kdf` provides HKDF-SHA-256 and HKDF-SHA-512 extract and expand into caller-owned storage. |
| `crypto_hash_*` and `crypto_generichash_*`                         | `potassium.hash` provides SHA digests and both unkeyed and keyed BLAKE2b under `potassium::hash`.                                                                   |
| `crypto_auth_*`                                                    | Use `potassium::auth` for HMAC tags, one-shot authentication, and verification, and `potassium::hash::keyed_hasher<A>` for streaming.                               |
| `crypto_aead_chacha20poly1305_*` and `crypto_aead_xchacha20poly1305_ietf_*` | `potassium.aead` provides combined and detached ChaCha authenticated encryption with associated data. |
| `crypto_aead_aegis128l_*`, `crypto_aead_aegis256_*` and `crypto_aead_aes256gcm_*` | `potassium.aead` also provides combined and detached AEGIS and AES256-GCM, with reusable AES256-GCM key precomputation. |
| `crypto_secretstream_xchacha20poly1305_*` | `potassium.secretstream` provides guarded sender and receiver states for ordered authenticated records. |
| Symmetric key generators such as `crypto_auth_keygen`              | `potassium.core` generates typed keys through `potassium::secret_key<KeyTag>`, `potassium::key_buffer_storage<KeyTag>`, and `potassium::make_secret_key<KeyTag>()`. |
| `sodium_init`, secure-memory utilities, and random byte generation | `potassium.core` exposes shared facilities such as `potassium::init`, `potassium::wipe`, and `potassium::random_fill` directly in `potassium`.                      |

Streaming HMAC moved to `potassium.hash` because it shares storage, finalization, and reset operations with keyed BLAKE2b.
For compatibility with libsodium's `crypto_hash()`, select `potassium::hash::sha512` explicitly.
`potassium::hash::default_algorithm` selects 32-byte BLAKE2b.

## Contrib

Contrib provides additions beyond the libsodium API, including Noise and SCRAM.
See the [Contrib documentation](docs/CONTRIB.md) for usage details.

## Build and test

Use CMake 4.5 or newer, Ninja 1.11 or newer, development files for libsodium 1.0.22 or newer, and a C++26 toolchain whose `std` module exports `std::indirect` and whose compiler supports deleted functions with reasons.
Use a libsodium build with page-backed secure allocations when relying on automatic wiping of guarded heap storage on release.
The test suite requires Catch2 v3, which is available in the full Nix development shell.
To configure without the test suite, pass `-DBUILD_TESTING=OFF`.
See [HACKING.md](HACKING.md) for the pinned Nix development shell, toolchain details, and CLion setup.

```sh
cmake --preset debug
cmake --build --preset debug
ctest --preset debug
```

Use `release` in the same commands for an optimized build in `build/release`.

## Using libpotassium

Choose one integration method per build.
All methods expose the same targets to C++ applications.

- Link `potassium::potassium` for `import potassium;` or individual modules.
  Application sources need no sodium headers.
  The library still depends on libsodium, and static builds propagate the required link dependency.
- Link `potassium::sodium` to also include `<sodium.h>` and call libsodium directly.
  This target exposes the same sodium dependency used by the library.
- Link `potassium::noise` for `import potassium.contrib.noise;`.
  This separate library links the core library publicly.

### Install and find the package

After building, install to a prefix and pass that prefix to the consuming project.

```sh
cmake --install build/debug --prefix "$PWD/prefix"
cmake -S tests/consumer -B build/consumer -G Ninja -DCMAKE_BUILD_TYPE=Debug -DCMAKE_PREFIX_PATH="$PWD/prefix"
cmake --build build/consumer
```

In a consumer using CMake 4.5 or newer with CXX enabled, link the desired target.

```cmake
find_package(libpotassium CONFIG REQUIRED)
target_link_libraries(application PRIVATE potassium::potassium)
```

All three targets are available without selecting components.
Use `find_package(libpotassium CONFIG REQUIRED COMPONENTS sodium)` to request interoperability explicitly.
Use `find_package(libpotassium CONFIG REQUIRED COMPONENTS noise)` to request Noise explicitly.
Versioned requests require the same release, for example `find_package(libpotassium 0.1.0 EXACT CONFIG REQUIRED)`.
There is no cross-release ABI guarantee or shared library version suffix.

Use relative GNUInstallDirs paths to retain relocatability.
CMake installs module sources under `CMAKE_INSTALL_INCLUDEDIR/potassium/modules` and package files under `CMAKE_INSTALL_LIBDIR/cmake/libpotassium`.
Use the same module-capable toolchain and compatible build configuration as the library (tested with GCC 16, libstdc++ and Ninja).
Keep C++ module scanning enabled.
CMake rebuilds binary module interfaces (BMIs) from installed sources using the consumer toolchain.
That step requires sodium development files even for core-only applications.
The installed `potassium.internal` module supplies public interfaces with implementation details and is unsupported for application use.

### Build from a parent project

With a source checkout inside the parent project, use either a subdirectory

```cmake
add_subdirectory(external/libpotassium)
target_link_libraries(application PRIVATE potassium::potassium)
```

or FetchContent with a local source directory.

```cmake
include(FetchContent)
FetchContent_Declare(libpotassium SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/external/libpotassium")
FetchContent_MakeAvailable(libpotassium)
target_link_libraries(application PRIVATE potassium::sodium)
```

All three targets require C++26 for consumers.
The independent project in `tests/consumer` accepts `-DCONSUMER_MODE=subdirectory` or `-DCONSUMER_MODE=fetch` to test these paths with this checkout.

### Selecting libsodium

Before adding or finding libpotassium, set `LIBPOTASSIUM_SODIUM_TARGET` to the name of an existing compatible target to override discovery.
The caller certifies libsodium 1.0.22 or newer and ABI compatibility when using this override.
CMake target names alone provide no reliable version check.
Otherwise discovery tries versioned CMake configs for `libsodium` (`libsodium::libsodium`) and `unofficial-sodium` (`unofficial-sodium::sodium`), then pkg-config for `libsodium>=1.0.22`.
No sodium sources are downloaded or bundled.
Installed packages repeat discovery locally, so supply the override again if a custom installation requires it.

### Build options

| Option | Standalone default | Embedded default |
| --- | --- | --- |
| `LIBPOTASSIUM_BUILD_EXAMPLES` | ON | OFF |
| `LIBPOTASSIUM_BUILD_TESTS` | `BUILD_TESTING` | OFF |
| `LIBPOTASSIUM_BUILD_DOCS` | OFF | OFF |
| `LIBPOTASSIUM_INSTALL` | ON | OFF |
| `LIBPOTASSIUM_HASH_ASSERTS` | OFF (ON in the debug preset) | OFF |

Set options before the first configuration.
For embedded test discovery, enable testing in the top-level parent and set `LIBPOTASSIUM_BUILD_TESTS=ON`.
Hash assertions propagate through the public targets to keep module builds consistent.
Use `BUILD_SHARED_LIBS=ON` for shared builds or OFF for static builds (the default).
Windows support is best-effort and static builds are recommended there.

## Examples

Each example builds as `potassium_example_<topic>` and runs as part of CTest when tests are enabled.
For example, run `./build/debug/potassium_example_init` after building.
The caller-owned variants show how to avoid dynamic allocation for keys, cryptographic state, and outputs where the API supports it.

| Topic | Usage variants |
| --- | --- |
| [Init](examples/init.cpp) | Library initialization and version information |
| [Core](examples/core.cpp) | Nonthrowing initialization, guarded and inline keys, random bytes, wiping, guarded allocators and PMR, and locking caller memory |
| [AEAD](examples/aead.cpp) | Combined and detached ciphertext, associated data, generated and explicit nonces, caller buffers, and reusable AES256-GCM precomputation |
| [Auth](examples/auth.cpp) | One-shot HMAC tags, verification, authentication failure, and inline streaming HMAC |
| [Box](examples/box.cpp) | Random and seeded key pairs, direct and precomputed encryption, anonymous sealed boxes, and caller-owned keys and outputs |
| [Hash](examples/hash.cpp) | One-shot and incremental digests, keyed BLAKE2b, active reset with key replacement, and state reuse after finalization |
| [KEM](examples/kem.cpp) | X-Wing encapsulation and decapsulation with guarded results or reusable caller buffers |
| [SCRAM-SHA-256](examples/contrib/scram_sha256.cpp) | Server verifier enrollment and mutual authentication |
| [SCRAM-SHA-256-PLUS](examples/contrib/scram_sha256_plus.cpp) | Mechanism selection and mutual authentication with channel binding |
| [Cached SCRAM credentials](examples/contrib/scram_sha256_cached.cpp) | Reuse client keys and a server verifier with and without channel binding |
| [SecretBox](examples/secretbox.cpp) | Combined and detached ciphertext, generated and explicit nonces, caller buffers, and authentication failure |
| [Secretstream](examples/secretstream.cpp) | Record streams, rekeying, final record verification, and reuse of guarded state, caller-owned state, and record buffers |
| [Sign](examples/sign.cpp) | Signed messages, detached signatures, key extraction, and Ed25519ph with reusable guarded or inline state |

## API documentation

With Doxygen installed, enable and build the HTML documentation with the following commands.

```sh
cmake --preset docs
cmake --build --preset docs
```

Open `build/docs/docs/html/index.html` to browse the documentation.
The documentation option defaults to `OFF`.
If enabled, Doxygen is required at configure time.

## Contributing

Follow the project rules in [AGENTS.md](AGENTS.md).
Enable soft wrapping in your editor so Markdown remains easy to read while keeping one sentence per line for focused diffs.

## AI usage

AI tools are used in developing libpotassium.
A human reviews and improves AI-assisted code, and pull requests containing AI-assisted code are accepted only after that manual review and improvement.
Each AI-assisted commit must attribute the assistance with a Git trailer in the following format.

```text
Assisted-By: Agent (Provider; underlying model)
```

## License

libpotassium is licensed under the [Boost Software License 1.0](LICENSE).
