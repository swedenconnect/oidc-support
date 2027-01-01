![Logo](images/sweden-connect.png)

# Building OpenID Connect Objects

![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)

-----

This page covers the builders of OpenID Connect requests, responses, and tokens, and how the parameters and claims of the Swedish OpenID Connect profile are added.

## Table of Contents

1. [**How the Builders Work**](#how-the-builders-work)

2. [**Authentication Requests**](#authentication-requests)

3. [**ID Tokens**](#id-tokens)

4. [**User Info Responses**](#user-info-responses)

<a name="how-the-builders-work"></a>
## 1. How the Builders Work

The Nimbus SDK has classes and builders for the OpenID Connect objects. The builders of this library are a convenience on top of them. They set the values that follow from the peer's metadata, when it is given, sign and encrypt with the application's keys, and give Nimbus objects. Builders are only provided for the objects where the Nimbus SDK leaves this work to the application, which are authentication requests, ID tokens, and user info responses.

A builder takes the application's keys as [ApplicationKeys](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/keys/ApplicationKeys.java), or as a `PkiCredential`, a [SymmetricKeyResolver](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/keys/SymmetricKeyResolver.java), or both, from which it creates the [ApplicationKeys](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/keys/ApplicationKeys.java). The algorithms and keys are chosen as described in [Keys, Signing, and Encryption](keys.html). A builder that encrypts to a peer takes the peer's public keys as a `JWKSet`, for example, from [JwksResolver](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/keys/JwksResolver.java), see [Section 6](keys.html#getting-the-keys-of-a-peer), [Getting the Keys of a Peer](keys.html#getting-the-keys-of-a-peer), of [Keys, Signing, and Encryption](keys.html). The builders make no HTTP calls.

A builder holds everything about one object. The settings that are the same for all objects, such as the keys and the issuer, can be kept in one builder, and `from` gives a new builder with its settings for each object.

```java
final IdTokenBuilder template = new IdTokenBuilder()
    .credential(credential)
    .symmetricKeyResolver(resolver)
    .issuer(issuer);

final JWT idToken = IdTokenBuilder.from(template)
    .clientId(clientId)
    .clientMetadata(clientMetadata)
    .clientKeys(clientKeys)
    .subject(subject)
    .nonce(nonce)
    .authTime(authTime)
    .accessToken(accessToken)
    .build();
```

<a name="authentication-requests"></a>
## 2. Authentication Requests

[AuthenticationRequestBuilder](https://github.com/swedenconnect/oidc-support/blob/main/oidc-rp-support/src/main/java/se/swedenconnect/oidc/rp/authn/AuthenticationRequestBuilder.java) builds the authentication request of a Relying Party for the authorization code flow, from the client ID, the redirect URI, and the OpenID Provider's issuer and authorization endpoint. The issuer and the endpoint are taken from the OpenID Provider's metadata, or set with `issuer` and `authorizationEndpoint`, which override the metadata. When the metadata is given, the request is checked against what the OpenID Provider supports, and the algorithms of a request object are chosen from it. The response type is always `code`, so the ID token never comes back through the browser. The scope always holds `openid`. `state` and `nonce` are created when they are not given. PKCE ([RFC 7636](https://www.rfc-editor.org/rfc/rfc7636)) is used with `S256`, unless the application turns it off or the OpenID Provider lists code challenge methods without `S256`. A response mode that is set must be one that the OpenID Provider lists, if it lists any. The build fails when the OpenID Provider requires pushed authorization requests, which are not supported.

The builder gives an [AuthenticationRequestContext](https://github.com/swedenconnect/oidc-support/blob/main/oidc-rp-support/src/main/java/se/swedenconnect/oidc/rp/authn/AuthenticationRequestContext.java), which holds four things:

- A [UserAgentObject](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/core/UserAgentObject.java) with everything needed to send the request through the user's browser. With `GET`, the application redirects the browser to its redirect URI. With `POST`, the application gives the browser a form that is posted to its URI, with its parameters as form fields. The default is `GET`, and `POST` when a request object is used, and the application can choose the method with `method`.
- The Nimbus `AuthenticationRequest` as it is sent.
- An [AuthenticationRequestState](https://github.com/swedenconnect/oidc-support/blob/main/oidc-rp-support/src/main/java/se/swedenconnect/oidc/rp/authn/AuthenticationRequestState.java), which the application saves and uses when the response arrives, see [Section 1](relying-party.html#keeping-the-state-of-a-request), [Keeping the State of a Request](relying-party.html#keeping-the-state-of-a-request), of [Relying Party Support](relying-party.html). It is serializable and holds the complete request with all parameters, also when they were sent in a request object, together with the OpenID Provider's issuer, the PKCE code verifier, and the time the request was made. This is what is needed to check the response and the ID token, also that the ID token holds what was asked for.
- The request object, if one is used.

```java
final AuthenticationRequestContext context = new AuthenticationRequestBuilder()
    .credential(credential)
    .providerMetadata(providerMetadata)
    .clientId(clientId)
    .redirectUri(redirectUri)
    .scope("profile")
    .acrValues("http://id.elegnamnden.se/loa/1.0/loa3")
    .build();

store.save(context.state());
final URI redirect = context.userAgentObject().toRedirectUri();
```

The parameters can be sent in a request object, as in OpenID Connect Core 1.0, [Section 6](https://openid.net/specs/openid-connect-core-1_0.html#JWTRequests), and [RFC 9101](https://www.rfc-editor.org/rfc/rfc9101). A request object is used when the application asks for one, gives a `request_uri`, or asks for encryption, and when the OpenID Provider requires one with `require_signed_request_object`. It holds the parameters with their JSON values, for example, `claims` as a JSON object, and the claims `iss`, `aud`, `iat`, `exp`, and `jti`. The request that is sent holds only `response_type`, `client_id`, `scope`, and the request object.

The request object is signed with the algorithm the Relying Party has registered in `request_object_signing_alg`, or with one of the algorithms the OpenID Provider accepts. It is sent unsigned, with the algorithm `none`, when the application turns signing off with `signRequestObject(false)` or the Relying Party has registered `none`. An unsigned request object cannot be used when the OpenID Provider requires a signed one, or with a sign request. It is passed by value, which the OpenID Provider must support with `request_parameter_supported`. When the application gives a `request_uri`, it is passed by reference, and the application makes the request object of the context available at that URI. When the application asks for encryption, the request object is encrypted to the OpenID Provider's keys if they allow it, and sent without encryption otherwise, see [Section 3](keys.html#encrypting-to-a-peer), [Encrypting to a Peer](keys.html#encrypting-to-a-peer), of [Keys, Signing, and Encryption](keys.html).

The parameters of [Authentication Request Parameter Extensions for the Swedish OpenID Connect Profile](https://www.oidc.se/specifications/request-parameter-extensions-1_1.html), which are the user message, the requested authentication provider, the original client ID, and the original client token, have methods of their own. The user message is given as a `UserMessage` of [oidc-sweden-nimbus](https://github.com/oidc-sweden/oidc-sweden-nimbus). The sign request of [Signature Extension for OpenID Connect](https://www.oidc.se/specifications/oidc-signature-extension-1_2.html) also has a method of its own and is given as a `SignRequest` of oidc-sweden-nimbus. When a request object is used, the sign request is part of it. Otherwise, it is sent as a parameter whose value is a JWT, signed as a request object is, as described in Signature Extension for OpenID Connect, [Section 3.1.1.1](https://www.oidc.se/specifications/oidc-signature-extension-1_2.html#as-a-custom-request-parameter). The application adds the scope and the `prompt` values that the specification requires, and the specification recommends `POST`. Other parameters are set with `parameter`. A value that is not a string, such as a map, is sent as a JSON string in the request and as JSON in a request object.

<a name="id-tokens"></a>
## 3. ID Tokens

[IdTokenBuilder](https://github.com/swedenconnect/oidc-support/blob/main/oidc-op-support/src/main/java/se/swedenconnect/oidc/op/idtoken/IdTokenBuilder.java) builds the ID token of an OpenID Provider, as in OpenID Connect Core 1.0, [Section 2](https://openid.net/specs/openid-connect-core-1_0.html#IDToken). The token holds `iss`, `sub`, `aud`, `iat`, and `exp`, and the claims that are set, for example, `nonce`, `auth_time`, `acr`, and claims about the user. Its lifetime is five minutes unless another is set. When the access token is given, `at_hash` is computed with the hash of the signing algorithm that is chosen.

The token is signed with the algorithm the Relying Party has registered in `id_token_signed_response_alg`, or with `RS256` when it has registered none. When the Relying Party has registered `id_token_encrypted_response_alg`, the token is encrypted to the Relying Party's keys as a nested JWT, or with the symmetric key for `dir` and the `A*KW` algorithms. The build fails when the registered values cannot be used, for example, because no keys of the Relying Party were given. The result is a Nimbus `JWT`, which is a `SignedJWT` or an `EncryptedJWT`.

<a name="user-info-responses"></a>
## 4. User Info Responses

[UserInfoResponseBuilder](https://github.com/swedenconnect/oidc-support/blob/main/oidc-op-support/src/main/java/se/swedenconnect/oidc/op/userinfo/UserInfoResponseBuilder.java) builds the user info response of an OpenID Provider, as in OpenID Connect Core 1.0, [Section 5.3.2](https://openid.net/specs/openid-connect-core-1_0.html#UserInfoResponse), from a Nimbus `UserInfo`. When the Relying Party has registered neither `userinfo_signed_response_alg` nor `userinfo_encrypted_response_alg`, the response is the user info as JSON. Otherwise, it is a JWT with the user info and the claims `iss` and `aud`. It is signed with the registered algorithm, and encrypted when the Relying Party has registered encryption. When only encryption is registered, the claims are encrypted without being signed. The result is a Nimbus `UserInfoSuccessResponse`.

```java
final UserInfoSuccessResponse response = new UserInfoResponseBuilder()
    .credential(credential)
    .issuer(issuer)
    .clientId(clientId)
    .clientMetadata(clientMetadata)
    .clientKeys(clientKeys)
    .userInfo(userInfo)
    .build();
```

-----

Copyright &copy; 2026, [Sweden Connect](https://www.swedenconnect.se). Licensed under version 2.0 of the [Apache License](http://www.apache.org/licenses/LICENSE-2.0).
