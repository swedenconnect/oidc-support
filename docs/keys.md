![Logo](images/sweden-connect.png)

# Keys, Signing, and Encryption

![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)

-----

This page covers how the keys of the application and of its peers are handled, with choosing the credential and the algorithm for signing and encryption, publishing the application's public keys, and getting the keys of a peer.

## Table of Contents

1. [**The Application's Keys**](#the-applications-keys)

2. [**Signing**](#signing)

3. [**Encrypting to a Peer**](#encrypting-to-a-peer)

4. [**Decrypting**](#decrypting)

5. [**Publishing the Application's Public Keys**](#publishing-the-applications-public-keys)

6. [**Getting the Keys of a Peer**](#getting-the-keys-of-a-peer)

<a name="the-applications-keys"></a>
## 1. The Application's Keys

The application's own keys are given to [ApplicationKeys](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/keys/ApplicationKeys.java) as a `PkiCredentialCollection` of [credentials-support](https://docs.swedenconnect.se/credentials-support/), or as a list of `PkiCredential` objects or a single `PkiCredential`, which are put in a collection. The collection decides which credentials are active, which are used for signing and for encryption, and which are published, from the metadata of each credential. This makes key rollover possible, where a new key is published before it is used and an old key is kept for decryption for a while.

```java
final ApplicationKeys keys = new ApplicationKeys(credentials, symmetricKeyResolver, null, null);
```

A symmetric key that the application has in common with one peer, for the `HS` algorithms, `dir`, and the `A*KW` algorithms, is given by a [SymmetricKeyResolver](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/keys/SymmetricKeyResolver.java), which the application gives to [ApplicationKeys](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/keys/ApplicationKeys.java) with its credentials. The resolver returns a [SymmetricKey](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/keys/SymmetricKey.java), which is made from a Nimbus `Secret`, an `OctetSequenceKey`, or a Java `SecretKey`. For a `client_secret`, the MAC key and the encryption key are derived as in [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html), [Section 10.1](https://openid.net/specs/openid-connect-core-1_0.html#Signing) and [Section 10.2](https://openid.net/specs/openid-connect-core-1_0.html#Encryption). An application that has only symmetric keys gives only a resolver, and its JWK Set is empty.

A symmetric key belongs to one client registration at one OpenID Provider. The resolver gets two identifiers, which are the same registration seen from each side, so that it works in the same way in a Relying Party and an OpenID Provider.

| Side | `applicationId` | `peerId` |
| :--- | :--- | :--- |
| OpenID Provider | its issuer | the client's `client_id` |
| Relying Party | its `client_id` at the OpenID Provider | the OpenID Provider's issuer |

```java
final SymmetricKeyResolver symmetricKeyResolver = (applicationId, peerId) -> {
  final String secret = registrations.getClientSecret(applicationId, peerId);
  return secret != null ? new SymmetricKey(new Secret(secret)) : null;
};
```

The code that makes a JWT gives the two identifiers with the requirements, and they are given with `decrypt`. The resolver is called only when a symmetric algorithm is possible, and at most once per call. When it has no key, the symmetric algorithms are not used.

The key handling does not read metadata. The code that makes a JWT, for example, the builder of an ID token, reads the peer's metadata and gives [ApplicationKeys](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/keys/ApplicationKeys.java) the requirements for the algorithms. The application calls the key handling directly only when it makes a JWT of its own.

<a name="signing"></a>
## 2. Signing

The requirements for signing, [SigningRequirements](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/keys/SigningRequirements.java), hold the type of JWT, the algorithm the peer has registered and whether it is binding, the algorithms the peer accepts, and the default of the specification. The algorithm is chosen in this order.

1. A binding registered algorithm is used, for example, the Relying Party's `id_token_signed_response_alg` when an OpenID Provider signs an ID token.
2. Without a registered algorithm, the default of the specification is used, for example, `RS256` for ID tokens ([OpenID Connect Dynamic Client Registration 1.0](https://openid.net/specs/openid-connect-registration-1_0.html), [Section 2](https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata)).
3. Otherwise, the candidates are the algorithms the peer accepts, or all supported algorithms if the peer has no list, each with the application's keys that can be used with it. A [SigningAlgorithmSelector](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/keys/SigningAlgorithmSelector.java) chooses among them.

The call fails with a [KeySelectionException](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/keys/KeySelectionException.java) when no key of the application can be used with the required algorithm, or with any of the candidates.

The default selector, [OrderedSigningAlgorithmSelector](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/keys/OrderedSigningAlgorithmSelector.java), chooses the first candidate in an order of algorithms that puts the `ES` algorithms before the `RS` and `PS` algorithms, and the `HS` algorithms last. When the peer has no list, an RSA key therefore signs with `RS256` and an EC key with the `ES` algorithm of its curve. The rules of credentials-support decide among the credentials. A credential with the usage `signing` is used before a credential without a usage, also when the credential without a usage would allow an algorithm that comes earlier in the order. Among several credentials, the most recently activated one is used. The application can give the selector its own order, or implement a selector of its own to choose among the candidates itself.

```java
final SigningRequirements requirements = SigningRequirements.builder("id_token")
    .registeredAlgorithm(registeredAlgorithm)
    .binding(true)
    .defaultAlgorithm(JWSAlgorithm.RS256)
    .peerMetadata(rpMetadata)
    .applicationId(issuer)
    .peerId(clientId)
    .build();

final SignedJWT idToken = keys.sign(claims, null, requirements);
```

The `kid` of the credential is set in the header. The `HS` algorithms are used with a symmetric key, which must be at least as long as the hash, so a `client_secret` shorter than 32 bytes cannot be used with `HS256`.

<a name="encrypting-to-a-peer"></a>
## 3. Encrypting to a Peer

A signed JWT is encrypted to a peer as a nested JWT, with the peer's public keys or a symmetric key. When the peer asks for encryption only, for example, a Relying Party that has registered `userinfo_encrypted_response_alg` but not `userinfo_signed_response_alg`, the claims are encrypted directly, as a JWT that is not signed. The requirements for encryption, [EncryptionRequirements](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/keys/EncryptionRequirements.java), hold the `alg` and `enc` the peer has registered and whether they are binding, the values the peer accepts, and the default encryption method of the specification.

An OpenID Provider encrypts an ID token or a user info response when the Relying Party has registered, for example, `id_token_encrypted_response_alg`. These values are binding, and `enc` is `A128CBC-HS256` when the Relying Party has registered no method. The call fails when no key of the Relying Party can be used with them.

A Relying Party encrypts a request object only when the application asks for it. Its registered `request_object_encryption_alg` and `request_object_encryption_enc` are not binding, and are used if the OpenID Provider accepts them and has a key for them. Otherwise, the candidates are the values the OpenID Provider accepts, each with the keys that can be used with them, and an [EncryptionAlgorithmSelector](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/keys/EncryptionAlgorithmSelector.java) chooses among them. The default selector, [OrderedEncryptionAlgorithmSelector](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/keys/OrderedEncryptionAlgorithmSelector.java), follows the order of the OpenID Provider's lists. When the OpenID Provider has no list, it uses `RSA-OAEP` for an RSA key and `ECDH-ES` for an EC key, with RSA keys first, and `A128CBC-HS256`. The other supported values follow in the default orders, so that a key that allows only one of them, for example, through its `alg`, can still be used. The application can replace these defaults.

```java
final EncryptionRequirements requirements = EncryptionRequirements.builder("request_object")
    .supportedAlgorithms(opAlgorithms)
    .supportedMethods(opMethods)
    .peerMetadata(opMetadata)
    .applicationId(clientId)
    .peerId(issuer)
    .build();

final JWEObject requestObject = keys.encryptIfPossible(signedRequestObject, requirements, opJwkSet);
```

`encrypt` fails with a [KeySelectionException](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/keys/KeySelectionException.java) that says why encryption is not possible, and `encryptIfPossible` gives `null` instead, so that the request object is sent signed only.

A key of the peer can be used when its key type fits the algorithm, its `use` is `enc` or not set, its `key_ops`, if set, allows the operation, and its `alg`, if set, is the algorithm. Keys whose `alg` is the algorithm are preferred, then keys with `use` `enc`. The `kid` of the key is set in the header.

<a name="decrypting"></a>
## 4. Decrypting

`decrypt` decrypts a JWE with the application's credentials for encryption. With a `kid` in the header, the credential with that key ID is used. Without a `kid`, the credentials whose key type fits the algorithm are tried in the order of credentials-support, which puts active credentials before those no longer active, and the first that decrypts is used. Revoked credentials are never used. For `dir` and the `A*KW` algorithms, the symmetric key that the resolver gives for the identifiers given with the call is used.

Decryption, like encryption, supports `RSA-OAEP`, `RSA-OAEP-256`, `RSA-OAEP-384`, `RSA-OAEP-512`, `ECDH-ES`, `ECDH-ES+A128KW`, `ECDH-ES+A192KW`, `ECDH-ES+A256KW`, `dir`, `A128KW`, `A192KW`, and `A256KW`, with the `A*CBC-HS*` and `A*GCM` encryption methods. `RSA1_5` is not supported.

<a name="publishing-the-applications-public-keys"></a>
## 5. Publishing the Application's Public Keys

`getJwkSet` gives the JWK Set to publish, for example, at the application's `jwks_uri`. It holds the public keys of the credentials that credentials-support says are to be published, which includes keys that are not yet active, except encryption keys. The `use` of a key comes from the credential's usage, `signing` or `encryption`, unless the credential's metadata says otherwise.

<a name="getting-the-keys-of-a-peer"></a>
## 6. Getting the Keys of a Peer

A peer publishes its keys in its metadata, either as a JWK Set in `jwks` or at a URL in `jwks_uri`. [JwksResolver](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/keys/JwksResolver.java) gets them from the metadata, with `jwks` first and `jwks_uri` otherwise. A JWK Set at a `jwks_uri` is fetched with the HTTP client and cache, see [Section 1](http-client.html#the-http-client), [The HTTP Client](http-client.html#the-http-client), of [HTTP Client and Cache](http-client.html).

```java
final JwksResolver resolver = new JwksResolver(client, null, null);

final PeerJwks keys = resolver.resolve("https://op.example.com", opMetadata);
```

The result, [PeerJwks](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/keys/PeerJwks.java), holds the public keys, how they were published, and when they were obtained. It can be written to JSON and read back. When the keys hold both signing and encryption keys, every key must have a `use`, as [OpenID Connect Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html), [Section 3](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata), requires for `jwks_uri`.

When a token is signed with a key that is not among the keys, the application calls `refresh`, which gets the keys again from the peer. This is done at most once every five minutes by default, so that tokens with made-up key identifiers cannot make the application fetch the keys again and again.

-----

Copyright &copy; 2026, [Sweden Connect](https://www.swedenconnect.se). Licensed under version 2.0 of the [Apache License](http://www.apache.org/licenses/LICENSE-2.0).
