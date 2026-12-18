![Logo](images/sweden-connect.png)

# Keys

![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)

-----

This page covers how the keys of the application and of its peers are handled, with choosing the credential and the algorithm for signing and encryption, publishing the application's public keys, and getting the keys of a peer.

## Table of Contents

1. [**Getting the Keys of a Peer**](#getting-the-keys-of-a-peer)

<a name="getting-the-keys-of-a-peer"></a>
## 1. Getting the Keys of a Peer

A peer publishes its keys in its metadata, either as a JWK Set in `jwks` or at a URL in `jwks_uri`. [JwksResolver](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/keys/JwksResolver.java) gets them from the metadata, with `jwks` first and `jwks_uri` otherwise. A JWK Set at a `jwks_uri` is fetched with the HTTP client and cache, see [Section 1](http-client.html#the-http-client), [The HTTP Client](http-client.html#the-http-client), of [HTTP Client and Cache](http-client.html).

```java
final JwksResolver resolver = new JwksResolver(client, null, null);

final PeerJwks keys = resolver.resolve("https://op.example.com", opMetadata);
```

The result, [PeerJwks](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/keys/PeerJwks.java), holds the public keys, how they were published, and when they were obtained. It can be written to JSON and read back. When the keys hold both signing and encryption keys, every key must have a `use`, as [OpenID Connect Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html), [Section 3](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata), requires for `jwks_uri`.

When a token is signed with a key that is not among the keys, the application calls `refresh`, which gets the keys again from the peer. This is done at most once every five minutes by default, so that tokens with made-up key identifiers cannot make the application fetch the keys again and again.

-----

Copyright &copy; 2026, [Sweden Connect](https://www.swedenconnect.se). Licensed under version 2.0 of the [Apache License](http://www.apache.org/licenses/LICENSE-2.0).
