# Contrib

## Noise

Link `potassium::noise` and import `potassium.contrib.noise` for experimental Noise handshakes and ordered transport.
Choose a pattern such as `potassium::contrib::noise::xx` explicitly and supply one span per public-key or payload field.
The default suite is `25519_ChaChaPoly_SHA256`.
The [Noise design](design/noise.md) describes custom patterns, provider contracts, peer identity checks and storage reuse.

## SCRAM-SHA-256 and SCRAM-SHA-256-PLUS

Import `potassium.contrib` for constructions that extend the libsodium API.
`potassium::contrib::scram_sha256` implements credential derivation and mutual authentication for SCRAM-SHA-256 and SCRAM-SHA-256-PLUS.
At enrollment, generate a fresh random salt and store it and the iteration count alongside the verifier's 32-byte `StoredKey` and 32-byte `ServerKey`, in that order.
On the client, derived credentials can be cached for the same password, salt, and iteration count and must be protected like the password. [RFC 7677](https://www.rfc-editor.org/rfc/rfc7677.html)

Pass UTF-8 passwords as `std::string`, `std::u8string`, or the corresponding views, already processed with SASLprep or unchanged by it.
Use `client_exchange` and `server_exchange` to generate nonces and construct and validate the four SCRAM wire messages.
The application prepares the client username, selects a server verifier for the username returned by `receive_client_first`, and transports the messages within its SASL protocol.
The returned username is an unauthenticated lookup key until `server_exchange::finish` succeeds.
The client authenticates the server only after `client_exchange::finish` succeeds.
The client accepts iteration counts from 4096 to 1,000,000 by default, with configurable bounds.
Both exchanges close on success or failure, and `reset()` allows their storage to be reused.

The exchange API uses the authentication identity as the authorization identity.
For mechanism negotiation, pass the peer's advertised mechanisms and local `channel_binding` to `client_exchange::start` with `client_negotiation`.
The client selects PLUS when the advertisement includes it and the transport supplies binding data.
Pass the selected mechanism to the SASL transport and provide the selected and advertised mechanisms and local binding to `server_exchange::receive_client_first` with `server_negotiation`.
The client sends GS2 `y` when it can bind but the advertisement offers only the plain mechanism, and a binding-capable server rejects that flag as a possible downgrade.
Set `require_channel_binding` to require PLUS on the client, and advertise only PLUS to require it on the server. [RFC 5802](https://www.rfc-editor.org/rfc/rfc5802.html)

Each peer supplies a channel-binding type and raw binary data obtained independently from the secure channel for the exchange.
SCRAM-SHA-256-PLUS authenticates the Base64 encoding of the GS2 header followed by those bytes in the `c=` attribute.
For TLS 1.3, use the `tls-exporter` type and obtain 32 bytes from the TLS exporter using the `EXPORTER-Channel-Binding` label and an empty context. [RFC 9266](https://www.rfc-editor.org/rfc/rfc9266.html)

For an existing protocol implementation, the standalone primitives accept the exact `client-first-message-bare`, `server-first-message`, and `client-final-message-without-proof` wire fragments through `auth_message`.
The caller of those primitives handles GS2 framing, Base64, nonce and channel binding checks, and iteration-count policy.
