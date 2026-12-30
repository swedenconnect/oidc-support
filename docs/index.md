![Logo](images/sweden-connect.png)

# OpenID Connect Support

![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)

-----

The [oidc-support](https://github.com/swedenconnect/oidc-support) repository comprises Java libraries for [OpenID Connect](https://openid.net/developers/specs/), usable by both Relying Parties and OpenID Providers.

The libraries extend the Nimbus OAuth 2.0 SDK, build and represent metadata, build OpenID Connect objects, handle keys, and give Relying Parties support for authentication, token, and user info requests, and the processing of their responses, without Spring.

## Modules

- `nimbus-oidc-addons` - Extensions to the Nimbus OAuth 2.0 SDK for OpenID Connect, with metadata builders and metadata classes.

- `oidc-support` - Generic OpenID Connect support for Relying Parties and OpenID Providers, with builders of OpenID Connect objects, key handling, and the HTTP client and cache for fetching from peers.

- `oidc-rp-support` - Relying Party support for authentication requests, token requests, user info requests, and the processing of their responses, without Spring.

- `oidc-op-support` - OpenID Provider support for building ID tokens and user info responses, without Spring.

- `oidc-spring-support` - Spring implementations of the HTTP client and the cache, with an HTTP transport on Spring's `RestClient`, and cache stores on Spring's cache support and on Spring Data Redis.

## Documentation

- [Metadata](metadata.html) - The metadata builders, the Nimbus metadata classes that write only the assigned values, the bean representation of Relying Party and OpenID Provider metadata, and the parameters that come from OpenID Federation 1.0.

- [Building OpenID Connect Objects](building-objects.html) - The builders of requests, responses, and tokens, and the parameters and claims of the Swedish OpenID Connect profile.

- [HTTP Client and Cache](http-client.html) - The HTTP client and the cache for requests to peers, for example, to get JWK Sets and discovery documents.

- [Keys, Signing, and Encryption](keys.html) - Choosing the credential and the algorithm for signing and encryption, publishing the application's public keys, and getting the keys of a peer.

- [Client Authentication](client-authentication.html) - The client authentication methods, `private_key_jwt` with a credential, and how the method is chosen from the OpenID Provider's metadata.

- [Relying Party Support](relying-party.html) - The authentication request and response, request objects, keeping the state of a request, the token request and ID token validation, and the user info request.

- [The Spring Boot Starter](spring-boot.html) - Setting up the Relying Party support from properties in a Spring Boot application.

- [Release Notes](release-notes.html)

-----

Copyright &copy; 2026, [Sweden Connect](https://www.swedenconnect.se). Licensed under version 2.0 of the [Apache License](http://www.apache.org/licenses/LICENSE-2.0).
