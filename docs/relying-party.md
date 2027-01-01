![Logo](images/sweden-connect.png)

# Relying Party Support

![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)

-----

This page covers the support for Relying Parties without Spring, with the authentication request and response, request objects, keeping the state of a request, the token request and ID token validation, and the user info request.

## Table of Contents

1. [**Keeping the State of a Request**](#keeping-the-state-of-a-request)

2. [**The Authentication Response**](#the-authentication-response)

<a name="keeping-the-state-of-a-request"></a>
## 1. Keeping the State of a Request

The authentication request is built with [AuthenticationRequestBuilder](https://github.com/swedenconnect/oidc-support/blob/main/oidc-rp-support/src/main/java/se/swedenconnect/oidc/rp/authn/AuthenticationRequestBuilder.java), see [Section 2](building-objects.html#authentication-requests), [Authentication Requests](building-objects.html#authentication-requests), of [Building OpenID Connect Objects](building-objects.html). Besides the request to send, it gives an [AuthenticationRequestState](https://github.com/swedenconnect/oidc-support/blob/main/oidc-rp-support/src/main/java/se/swedenconnect/oidc/rp/authn/AuthenticationRequestState.java), which the application saves until the response arrives. The state is serializable and holds the complete request, the OpenID Provider's issuer, the PKCE code verifier, and the time of the request.

A user may have several logins going at once, for example, in two browser tabs. The application therefore keeps the states by their `state` value, and removes a state when its response is processed, so that a response cannot be used twice. A request may never get a response, for example, when the user aborts at the OpenID Provider, so the application also drops states after a maximum age, counted from the time of the request, for example, through the expiry of the HTTP session. [AuthenticationRequestStateStore](https://github.com/swedenconnect/oidc-support/blob/main/oidc-rp-support/src/main/java/se/swedenconnect/oidc/rp/authn/AuthenticationRequestStateStore.java) is an interface for this, with `save` and `remove`. The processing of the response does not use the interface. It takes the state that the application has found.

[HttpSessionAuthenticationRequestStateStore](https://github.com/swedenconnect/oidc-support/blob/main/oidc-rp-support/src/main/java/se/swedenconnect/oidc/rp/authn/HttpSessionAuthenticationRequestStateStore.java) implements the interface on the HTTP session, with each state in a session attribute of its own. It is created for the session of the current request and needs the Jakarta Servlet API, which the application gives. Without a maximum age, the states are kept until the session expires. When a maximum age is given, the states of the session that are older are dropped when a state is saved, and an older state is not given when it is removed.

```java
final AuthenticationRequestStateStore store =
    new HttpSessionAuthenticationRequestStateStore(request.getSession(), null, null);
store.save(context.state());
```

<a name="the-authentication-response"></a>
## 2. The Authentication Response

An [AuthenticationResponseProcessor](https://github.com/swedenconnect/oidc-support/blob/main/oidc-rp-support/src/main/java/se/swedenconnect/oidc/rp/authn/AuthenticationResponseProcessor.java) processes the authentication response, as in OpenID Connect Core 1.0, [Section 3.1.2.5](https://openid.net/specs/openid-connect-core-1_0.html#AuthResponse), and gives the authorization code. [DefaultAuthenticationResponseProcessor](https://github.com/swedenconnect/oidc-support/blob/main/oidc-rp-support/src/main/java/se/swedenconnect/oidc/rp/authn/DefaultAuthenticationResponseProcessor.java) is the implementation of the library. The application gives the received parameters and the response mode they arrived in as [AuthenticationResponseParameters](https://github.com/swedenconnect/oidc-support/blob/main/oidc-rp-support/src/main/java/se/swedenconnect/oidc/rp/authn/AuthenticationResponseParameters.java), together with the saved state. The application reads the parameters from the query of the redirect URI, from the posted form with `form_post`, or from the fragment, which a script in the browser passes on to the application.

```java
final AuthenticationResponseParameters response =
    new AuthenticationResponseParameters(ResponseMode.QUERY, queryParameters);
final AuthenticationRequestState state = store.remove(new State(queryParameters.get("state").getFirst()));
try {
  final AuthorizationCode code = processor.process(response, state);
  ...
}
catch (final AuthenticationErrorResponseException e) {
  // The OpenID Provider answered with an error, for example, access_denied
}
catch (final AuthenticationResponseException e) {
  // The response cannot be processed
}
```

The processor checks the following:

- The response arrived in the response mode of the request, or in `query` when the request has none.
- The `state` of the response is the `state` of the saved request.
- The `iss` parameter of [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207), which protects against a response from one OpenID Provider being passed off as coming from another. When `iss` is present, it must be the issuer of the saved request. When it is missing, the response is rejected if the OpenID Provider's metadata has `authorization_response_iss_parameter_supported`, or if the application has called `setRequireIssuer(true)` to require it from every OpenID Provider.

The OpenID Provider's metadata is given to the processor as a function from the issuer, so that it can come from configuration, from OpenID Connect Discovery 1.0, or from OpenID Federation. The processor does not fetch it, and asks for it only when a response has no `iss`.

These checks are also made for an error response, before it is reported. An error response from the OpenID Provider throws [AuthenticationErrorResponseException](https://github.com/swedenconnect/oidc-support/blob/main/oidc-rp-support/src/main/java/se/swedenconnect/oidc/rp/authn/AuthenticationErrorResponseException.java) with the OpenID Provider's error and the error code `error.oidc.op-error-response`. A response that cannot be processed throws [AuthenticationResponseException](https://github.com/swedenconnect/oidc-support/blob/main/oidc-rp-support/src/main/java/se/swedenconnect/oidc/rp/authn/AuthenticationResponseException.java), whose error code tells why, for example, `error.oidc.state-mismatch`. The codes are listed in [RpErrorCodes](https://github.com/swedenconnect/oidc-support/blob/main/oidc-rp-support/src/main/java/se/swedenconnect/oidc/rp/RpErrorCodes.java). Both are checked exceptions, since an error from the OpenID Provider is an answer to the request, while a response that cannot be processed comes from an attack or an error.

-----

Copyright &copy; 2026, [Sweden Connect](https://www.swedenconnect.se). Licensed under version 2.0 of the [Apache License](http://www.apache.org/licenses/LICENSE-2.0).
