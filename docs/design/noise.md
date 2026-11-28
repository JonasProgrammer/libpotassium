<!-- SPDX-FileCopyrightText: 2026 libpotassium team -->
<!-- SPDX-License-Identifier: BSL-1.0 -->

# Experimental Noise protocol framework

Call `potassium::init()` once before starting a handshake.
An application chooses a Noise pattern to express what its peers already know and which party must prove possession of which key.
The C++ API requires that choice explicitly and supplies an interoperable default algorithm suite, `25519_ChaChaPoly_SHA256`.
For example, selecting `XX` gives both parties a way to learn the other's static public key during the exchange.
The application decides whether each learned key belongs to its intended peer.
The protocol baseline is [The Noise Protocol Framework, revision 34](https://noiseprotocol.org/noise_rev34.pdf).

## Module and build boundary

The public API is in the named module `potassium.contrib.noise`, namespace `potassium::contrib::noise`, with sources under `src/contrib/noise/`.
The module has its own `potassium_noise` CMake library with a public `CXX_MODULES` file set, public C++26 compile feature, and `target_link_libraries(potassium_noise PUBLIC potassium)`.
A consumer links `potassium_noise` and writes `import potassium.contrib.noise;`.
Keep imports from `potassium` and `potassium.contrib` to Noise out of the dependency graph so the existing target can build alone and Noise can build against its public interfaces.
Noise imports `std` and public potassium primitive modules by name.
Only libpotassium's primitive implementations call the backend.
A downstream target needs only `target_link_libraries(app PRIVATE potassium_noise)` to consume the module.
Moving this source directory and target to a separate project would require a discoverable libpotassium target and compatible module toolchain.

## Message boundary

One successful handshake step consumes or produces the fields of one Noise message.
An `e` or `s` token contributes one field, each DH token contributes zero, and the implicit payload always contributes one, even when empty.
The application supplies one span per field in wire order and owns their backing buffers.
For a contiguous packet these can be subspans of the same allocation, and scatter/gather callers can use distinct allocations.
Provide a query on the current step that reports the public-key field lengths and payload overhead before any state mutation.
On input the application can use those lengths and the enclosing message boundary to identify the remaining payload field.
Noise checks field count, keyed field expansion, and the 65,535-byte aggregate limit with overflow-safe arithmetic before processing peer input.
It operates on opaque payload bytes and leaves concatenation, length prefixes, parsing application data and network I/O to the caller.

For `XX` with the default suite, the responder's second message has three fields of lengths 32, 48 and `payload_size + 16` bytes.
These are the clear ephemeral key, the encrypted static key with its tag, and the encrypted payload with its tag.
The payload's associated data already commits to the first two fields.

## Compile-time handshake patterns

`potassium.contrib.noise` exports incomplete identity tags for the 12 fundamental interactive patterns `nn`, `nk`, `nx`, `kn`, `kk`, `kx`, `xn`, `xk`, `xx`, `in`, `ik`, and `ix`. [Noise revision 34, section 7.5](https://noiseprotocol.org/noise.html#interactive-handshake-patterns-fundamental)
`n`, `k`, and `x` are the built-in one-way patterns, which use only the initiator-to-responder `c1` from `Split`. [Noise revision 34, section 7.4](https://noiseprotocol.org/noise.html#one-way-handshake-patterns)
Defer the named deferred-pattern catalog, `fallback`, and pre-shared key (PSK) modifiers.
PSK support would add a `psk` token, three-output key derivation, key mixing at every `e` including pre-messages, and the PSK-specific validity rule.

A `pattern_traits<Tag>` specialization associates a pattern tag with a `pattern_definition` containing the explicit Noise pattern name, the initiator and responder pre-messages in that order, and the ordered handshake messages.
The DSL uses incomplete token tags `e`, `s`, `ee`, `es`, `se`, and `ss`, with DH token letters always in initiator-responder order.
The initiator sends the first handshake message and the sender alternates, so each `message<...>` only specifies its tokens.
`message<>` sends a payload with no explicit tokens, and every message processes its payload after its tokens, including a zero-length payload.
A pre-message specifies public keys already shared outside the handshake and has no payload.
Initialization mixes the prologue, then the initiator's pre-message keys, then the responder's, preserving token order within each. [Noise revision 34, sections 5.3 and 7.1](https://noiseprotocol.org/noise.html#handshake-pattern-basics)

The library describes `XX` with the same DSL available to callers.

```cpp
namespace potassium::contrib::noise
{
struct xx;

template <>
struct pattern_traits<xx>
{
    using definition = pattern_definition<"XX", pre_message<>, pre_message<>, message<e>, message<e, ee, s, es>, message<s, se>>;
};
}  // namespace potassium::contrib::noise
```

This custom example supplies the responder's static public key in advance and adds an initiator payload-only message after the response.

```cpp
import potassium.contrib.noise;

namespace app
{
struct acme1;
}

namespace noise = potassium::contrib::noise;

template <>
struct potassium::contrib::noise::pattern_traits<app::acme1>
{
    using definition =
            noise::pattern_definition<"ACME1", noise::pre_message<>, noise::pre_message<noise::s>, noise::message<noise::e, noise::es>, noise::message<noise::e, noise::ee>, noise::message<>>;
};
```

Both peers use the same definition and pattern name when constructing `Noise_<pattern>_<dh>_<cipher>_<hash>`.
The validator requires a nonempty uppercase ASCII alphanumeric pattern name, reserves standardized names for their assigned definitions, and checks the complete protocol name's 255-byte limit when the pattern is combined with a suite.
The application assigns a unique wire name to each custom pattern definition because peers bind that name into their transcript. [Noise revision 34, sections 8 and 14](https://noiseprotocol.org/noise.html#protocol-names-and-modifiers)

### Pattern validation

Validate built-in and custom definitions at compile time with the same token walk, reporting the offending role, message, or token where possible.
The validated definition records the input keys required for each role and the ordered messages the handshake executes.

- Require each pre-message to be empty, `e`, `s`, or `e, s`, and require at least one handshake message.
- Treat a single-message handshake as one-way and a handshake of two or more messages as interactive.
- Track which keys each role possesses and which public keys the peer has received, starting with the pre-messages, and require each side to have its local private key and the remote public key at every DH.
- Allow one `e` and one `s` per sender across the pre-messages and handshake messages, and one occurrence of each DH token across the handshake.
- At each encrypted send, including the implicit payload and each enabled transport direction after `Split`, require the sender's ephemeral public key to have been shared.
- For initiator encryption, require `ee` once `se` has occurred and `es` once `ss` has occurred.
- For responder encryption, require `ee` once `es` has occurred and `se` once `ss` has occurred.
- Require a DH contribution before splitting into transport keys.

The checks follow Noise's DH and encryption invariants, and the library additionally rejects a pattern that would derive transport keys entirely from public inputs. [Noise revision 34, sections 7.3 and 14](https://noiseprotocol.org/noise.html#handshake-pattern-validity)
Applications provide fresh ephemeral key pairs for any `e` pre-messages and are responsible for reviewing a custom pattern's authentication and payload security properties. [Noise revision 34, sections 7.7 and 14](https://noiseprotocol.org/noise.html#security-considerations)

## Cryptographic providers

Parameterize the Noise suite on independent compile-time DH, cipher, and hash providers so handshake patterns can use any compatible combination without runtime dispatch.
Use incomplete algorithm and key-purpose tags for identity and complete provider types or traits for operations and sizes.
The contract follows the [Noise cryptographic functions](https://noiseprotocol.org/noise.html#crypto-functions).

| Provider | Contract | Initial implementation |
| --- | --- | --- |
| DH | Publish `DHLEN` and typed public and private key views, generate a fresh key pair into supplied storage, and derive exactly `DHLEN` bytes of raw shared material into confidential storage. | Expose `25519` through a new public `potassium.dh` wrapper whose backend uses `crypto_scalarmult_curve25519_base` and `crypto_scalarmult_curve25519`, using the backend's rejection of low-order inputs as a DH error. |
| Cipher | Accept a 32-byte key, an explicit `uint64_t` nonce, associated data, and exact caller buffers for combined authenticated encryption and decryption with a 16-byte tag. | Adapt `aead::chacha20poly1305_ietf` with `seal_into` and `open_into`, encoding the nonce as four zero bytes followed by the little-endian counter. |
| Hash | Publish `HASHLEN` (32 or 64) and `BLOCKLEN`, hash one or more input spans in order, and derive HKDF blocks using HMAC of the same hash. | Adapt `hash::sha256` with `hash_into` and incremental `hasher` (32-byte digest, 64-byte block), plus HKDF-SHA-256. |

The cipher adapter owns nonce encoding, and the Noise state owns counter initialization, advancement, and exhaustion.
Reserve the maximum nonce for Noise rekeying, which is deferred from the initial API.
The current AEAD caller-buffer APIs require output disjoint from all inputs, which still permits allocation-free processing with caller-owned output buffers.

Use RFC 5869 extract with the current chaining key as salt and Noise input key material as IKM, then expand with empty `info` into two or three consecutive `HASHLEN`-byte blocks.
`MixKey` and `Split` use two blocks, including empty IKM for `Split`, while `MixKeyAndHash` uses three blocks for PSK patterns.
The state copies the first 32 bytes of cipher-key blocks into the cipher key and retains the full length of chaining keys and transcript digests.
Write pseudorandom keys and derived blocks into confidential storage and wipe temporary material as soon as the state has consumed it.
The Noise SHA providers use `kdf::extract_into` and `kdf::expand_into` for their matching HMAC-based derivation.
The public `potassium.kdf` module wraps the SHA-256 and SHA-512 HKDF families and writes outputs directly into caller-owned storage. [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869.html), [libsodium HKDF](https://doc.libsodium.org/key_derivation/hkdf)

A reusable raw X25519 wrapper can own key generation, public-key derivation for imported private keys, and raw shared-material derivation with separate private-key and shared-material purposes.
Reuse `public_key<A>` and `public_key_ref<A>` by defining `algorithm_traits<A>::public_key_size`, which is their only dimension requirement.
`box::precompute` produces a construction-specific `beforenm` key, and `potassium.kem` implements X-Wing, so the initial suite needs a raw X25519 operation. [libsodium X25519](https://doc.libsodium.org/advanced/scalar_multiplication), [Noise 25519](https://noiseprotocol.org/noise.html#the-25519-dh-functions)

Keep protocol-specific naming, nonce encoding, HKDF output roles, and transcript handling in the Noise module.
Reuse `key_ref`, `key_out`, `key_buffer_storage`, guarded storage, and `wipe` as appropriate for derived and held material.
Derive the protocol name from the pattern and the providers' canonical wire names at compile time, producing `Noise_XX_25519_ChaChaPoly_SHA256` for `XX` with the initial suite.
Validate names and the 255-byte limit against the specification, and bind the exact case-sensitive ASCII bytes with no terminating NUL into `InitializeSymmetric`.
An alternative provider may claim an existing wire name only if it implements the same wire algorithm, including nonce encoding and derivation semantics. [Noise protocol names](https://noiseprotocol.org/noise.html#protocol-names-and-modifiers)

The suite declaration is `protocol<Pattern, Dh, Cipher, Hash>`.
Only the last three arguments have defaults.
The supplied hash providers accept `potassium::hash::sha256` and `potassium::hash::sha512`, each with its matching HKDF.
The algorithm arguments are identity tags.
The public customization points are `dh_traits<Dh>`, `cipher_traits<Cipher>`, and `hash_traits<Hash>` in the Noise namespace.
Put the `DhFunction`, `CipherFunction` and `HashFunction` concepts beside their consuming suite.
A downstream module can make a trait specialization reachable for its own tag and instantiate the suite without editing the interpreter or registering the tag in libpotassium.

Each specialization supplies a constexpr `wire_name` and a trivial `scratch_type` whose zeroed representation is ready for use.
The storage owner supplies the alignment and wipes scratch on close and before storage reuse.
In the following expressions, `out` denotes a disjoint writable destination of the required extent, and each fallible expression must be `noexcept` and return `std::expected<void, potassium::errc>`.

| Concept | Operations required on the trait for tag `A` |
| --- | --- |
| `DhFunction<A>` | `generate_into(scratch, public_out, private_out, std::nothrow)` and `agree_into(scratch, private_key, peer_public, shared_out, std::nothrow)`, with a common public and shared size of at least 32 bytes and a provider-defined private-key size. |
| `CipherFunction<A>` | `seal_into(scratch, key, counter, ad, plain, out, std::nothrow)` and `open_into(scratch, key, counter, ad, sealed, out, std::nothrow)` with the dimensions in the provider table. |
| `HashFunction<A>` | `digest_into(scratch, input_spans, out, std::nothrow)` and `hkdf_into(scratch, chaining_key, input, blocks_out, std::nothrow)`, where the initial engine requests two consecutive digest-sized blocks. |

Concepts can check sizes, types and exception specifications.
Wire equivalence, cryptographic strength, erasure of temporary secrets, and allocation-free execution with supplied scratch are semantic obligations of the provider.

## Handshake execution

The two roles run the same token interpreter over one pattern description.
Role selection determines which local private key and remote public key participate in each DH.
For example, `es` always pairs the initiator's ephemeral with the responder's static, including when it appears in a message sent by the responder.
The role also selects the required startup inputs, such as a responder static key pair and a previously authenticated responder public key for the two sides of `NK`.
Generate a fresh local ephemeral when executing an outbound `e`.
A pre-message ephemeral requires an already established, single-use key pair supplied by the application.

| Transition | Required effect |
| --- | --- |
| Start | Initialize the transcript hash from the ASCII protocol name, zero-padded to the digest size or hashed if longer, and copy it into the chaining key with the cipher unkeyed. |
| Bind context | Mix the prologue even if empty, then mix each pre-message public key in canonical order. |
| Public ephemeral | Mix the exact transmitted public-key bytes into the transcript. |
| DH | Feed the raw agreement into Noise HKDF keyed by the chaining key, replace the chaining key with its first output, and install the first 32 bytes of its second output as the cipher key with counter zero. |
| Static or payload | Use the current transcript hash as AEAD associated data when keyed, or pass the bytes through when unkeyed, then hash the previous transcript hash followed by the exact wire field including any tag. |
| Finish | Split the final chaining key with empty HKDF input, take the first 32 bytes of each output as its directional cipher key, and preserve the final handshake hash for channel binding. |
| Transport | Use empty associated data and a separate implicit counter per direction, starting at zero and rejecting the reserved all-ones value. |

The application chooses what to send at each step according to the pattern's payload security properties.
For example, `XX` sends the first payload in the clear and learns the responder's static key in the second message.
Keep negotiation, credential verification, out-of-order transport and rekey coordination outside the initial API.
The processing and payload-security rules are defined in [Noise sections 5 and 7](https://noiseprotocol.org/noise.html#processing-rules).

## Handshake state and field operations

`start_initiator<Protocol>(parameters)` and `start_responder<Protocol>(parameters)` create distinct move-only `initiator_handshake<Protocol>` and `responder_handshake<Protocol>` types.
Their parameter types require exactly the pre-existing local key pairs and peer pre-message keys identified for that role, plus an optional prologue defaulting to empty.
Start copies required key material into the session and consumes the prologue synchronously, so the caller need not keep parameter views alive.
Each handshake tracks the next flight and publishes its direction, ordered wire fields, fixed field sizes and payload expansion through `next_message()`.
`next_message()` returns an empty optional after the last flight or closure.

| Operation | Arguments | Success |
| --- | --- | --- |
| `write_message_into` | Plaintext payload, span of writable wire-field spans | Writes the next outbound Noise flight |
| `read_message_into` | Span of read-only wire-field spans, plaintext payload destination | Processes the next inbound Noise flight |
| `remote_static` | None | Optional snapshot of the peer static public key |
| `split` on a mutable rvalue | Optional send and receive storage handles | Returns the permitted local directions and the final handshake hash |

`remote_static()` exposes a configured pre-message key or the key learned from a successful inbound flight.
For `XX`, the initiator can check its responder key pin after the second flight and abort before sending its static key in the third.
Applications validate learned identities according to their protocol.

After the final successful flight, derive the permitted pending directional keys, record the final hash, and wipe the now-unused handshake secrets immediately.
At this point the application can still inspect the peer static key, and the pending keys stay in confidential storage until split or close.
`split()` releases the permitted directional states exactly once and wipes the pending keys before returning.

## Directional transport

Split's first key is for initiator-to-responder traffic and its second is for responder-to-initiator traffic.
`split()` maps these protocol directions to the local `transport_sender<Protocol>` and `transport_receiver<Protocol>`.
An interactive split returns both in a `transport_pair<Protocol>`.
For a one-way pattern, discard and wipe the unused second key immediately and return only a sender to the initiator or a receiver to the responder, plus the handshake hash in either case.
Each move-only direction starts with a private nonce counter of zero.
`send.seal_into(plaintext, ciphertext)` and `receive.open_into(ciphertext, plaintext)` use empty associated data and advance only their own counter on success.
The ciphertext is one ordered Noise record with a 16-byte tag and a total length of at most 65,535 bytes.
The caller supplies exact buffers and delivers records in order.
The reserved counter value `2^64 - 1` is never used for a record.
When a counter reaches that value the direction wipes its state and reports closure through `closed()`.

## Storage and failure semantics

`handshake_state_storage<Protocol>` and `transport_state_storage<Protocol>` are move-only handles that allocate guarded storage by default.
Each can instead borrow a dedicated `handshake_state_type<Protocol>` or `transport_state_type<Protocol>` from a custom owner or from `inplace_handshake_state<Protocol>::get()` or `inplace_transport_state<Protocol>::get()`.
The borrowed state must stay alive at a stable address and be reserved exclusively for the handle and its successors.
Start and split operations consume supplied handles on success, and initialization failure wipes partial state and leaves the supplied handles with the caller.
Each operation requires exclusive access to its handle and output spans until the call returns.
Default `split()` acquires all required transport allocations before transferring any keys, so an allocation failure leaves the completed handshake ready to retry.
Moves transfer handles, and destruction and replacement wipe released confidential state.
`std::move(operation).close_for_reuse()` wipes any remaining confidential state and returns its storage handle for a new operation.
After split or terminal failure, the closed handle still supports `close_for_reuse()` so the caller can recover its wiped allocation.
With supplied state and I/O spans, start, message processing and split are allocation-free.

Every fallible operation has a throwing overload and a `noexcept` overload ending in `std::nothrow_t const&` and returning `std::expected<T, errc>`.
Operations that only write into spans return `std::expected<void, errc>` in the nonthrowing form.
The throwing overload delegates and translates the error through `throw_error`.
Preflight checks the turn, field count, exact sizes and total lengths before any mutation.
Document that every output must be disjoint from all inputs and other outputs as a caller precondition with `@pre`, and validate lengths and counts from the peer at runtime.
Preflight rejection returns `errc::crypto_failed` and preserves state and output.
If a provider fails during handshake processing, including final key derivation, erase all outputs of the call, close and wipe the handshake, and return `errc::crypto_failed`.
A transport authentication failure returns the same error and wipes the plaintext destination while preserving the receive key and counter.
An unexpected transport encryption failure wipes the output and closes the send direction.
Owning paths translate `std::bad_alloc` to `errc::allocation_failed` and catch only exceptions they can translate.

## Example with caller-owned storage

This `XX` initiator uses a 25519 and ChaChaPoly suite with empty handshake payloads.
For this pattern, pass `initiator_parameters<Protocol>{.local_static = {static_public, static_private}, .prologue = prologue}` with matching static key spans.
The application callbacks send wire fields in order and return a correctly framed inbound field list whose bytes remain alive through the read.
The caller sizes the transport ciphertext destination to the message length plus 16 bytes.

```cpp
import potassium.contrib.noise;
import std;

namespace noise = potassium::contrib::noise;

using Protocol = noise::protocol<noise::xx>;

bool run_xx(auto const& parameters, auto const& expected_responder, auto send_fields, auto receive_fields, std::span<std::byte const> message, std::span<std::byte> ciphertext)
{
    using field = std::span<std::byte>;
    noise::inplace_handshake_state<Protocol> handshake_state;
    noise::inplace_transport_state<Protocol> send_state, receive_state;
    auto handshake = noise::start_initiator<Protocol>(parameters, noise::handshake_state_storage<Protocol>{handshake_state.get()});

    std::array<std::byte, 32> ephemeral;
    std::array<field, 2> first{ephemeral, field{}};
    handshake.write_message_into({}, first);
    send_fields(first);

    auto const second = receive_fields();
    handshake.read_message_into(second, {});
    auto const peer = handshake.remote_static();
    if (!peer || peer->storage != expected_responder.storage) return false;

    std::array<std::byte, 48> encrypted_static;
    std::array<std::byte, 16> encrypted_empty_payload;
    std::array<field, 2> third{encrypted_static, encrypted_empty_payload};
    handshake.write_message_into({}, third);
    send_fields(third);

    auto transport = std::move(handshake).split(noise::transport_state_storage<Protocol>{send_state.get()}, noise::transport_state_storage<Protocol>{receive_state.get()});
    transport.send.seal_into(message, ciphertext);
    return true;
}
```

## Interoperability and acceptance

- Compare each side against fixed, independently produced vectors for the advertised patterns and suite, including every handshake field, the final handshake hash, and transport ciphertext in each permitted direction.
  The test fixtures select the full protocol name from the [pinned Cacophony vectors](https://github.com/haskell-cryptography/cacophony/blob/8ee9d41e34a1a596cfa3ab12aa4069ff87dc1247/vectors/cacophony.txt).
  Supply fixed ephemeral secrets through a test provider retaining the standard primitive semantics and protocol name.
- Exercise a second conforming provider through the public import in a downstream translation unit, including a 64-byte hash suite that checks cipher-key truncation.
  Confirm a custom pattern with its own name yields a distinct transcript even when its token sequence matches a standard pattern.
- Compile-check accepted and rejected declarations, including key availability in pre-messages, duplicate DH, and the restrictions on each possible transport sender.
  Check one-way sessions expose only their permitted direction.
- Test an empty prologue and payload, a changed prologue, a low-order peer key, a corrupted static field or final tag, mismatched fields, the maximum message and one byte over, wrong turns, and the reserved nonce boundary.
  Assert the specified state and output behavior on both overload families.
- Run the same exchange with guarded, borrowed and in-place storage, with allocation failure injected into each owning factory and split.
  Inspect borrowed storage after success, abort, move assignment and destruction, and count allocations across close and reuse.
  Verify that a failure in a late field cannot publish a successful step or leave recoverable plaintext in the destination.

## Design decisions

| ID | Choice | Reason and cost |
| --- | --- | --- |
| D1 | Give Noise a separate target and explicit import from the outset. | Extraction preserves the import path and existing consumers do not acquire a reverse dependency, at the cost of an extra link target. |
| D2 | Require an explicit pattern and default the three algorithms. | Choosing a pattern determines peer authentication and the safety of early payloads, while the exact suite can have a stable interoperable default. |
| D3 | Describe patterns and suites at compile time. | Both roles can use one validated description and fixed-size storage, while applications negotiating several suites must dispatch among compiled choices. |
| D4 | Ship the base one-way and fundamental interactive patterns first. | These exercise pre-messages, both directions and the full base DH token set, while PSKs and fallback each need additional state and validation. |
| D5 | Mutate the handshake only through whole steps over caller-owned fields. | This keeps transcript order under library control at the cost of requiring all field buffers for a step to be available together. |
| D6 | Add raw DH and HKDF at the potassium primitive boundary and keep Noise naming, nonce formatting and the key schedule in contrib. | Both operations can serve other protocols without imposing Noise semantics on potassium users. |
| D7 | Give each live transport direction exclusive storage and its own counter. | Split can hand the directions to independent owners without sharing a nonce allocator, at the cost of reserving storage for each live direction. |
| D8 | Abort and wipe on handshake cryptographic failure. | A partially consumed step cannot accidentally reuse an ephemeral or nonce, while a retry after that point costs a fresh handshake. |
| D9 | Pass the nothrow tag by const reference across the primitive and provider interfaces. | This preserves the `std::nothrow` call syntax and avoids a GCC 16.2 optimized tail call that overwrote a caller's saved payload pointer when forwarding the empty tag by value. |
