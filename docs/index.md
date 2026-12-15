![Logo](images/sweden-connect.png)

# OpenID Connect Support

![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)

-----

The [oidc-support](https://github.com/swedenconnect/oidc-support) repository comprises Java libraries for [OpenID Connect](https://openid.net/developers/specs/), usable by both Relying Parties and OpenID Providers.

The libraries extend the Nimbus OAuth 2.0 SDK, build and represent metadata, build OpenID Connect objects, handle keys, and give Relying Parties support for authentication, token and user info requests and the processing of their responses, without Spring.

## Modules

- `nimbus-oidc-addons` - Extensions to the Nimbus OAuth 2.0 SDK for OpenID Connect, with metadata builders and metadata classes.

- `oidc-support` - Generic OpenID Connect support for Relying Parties and OpenID Providers, with metadata representations, builders of OpenID Connect objects and key handling.

- `oidc-rp-support` - Relying Party support for authentication requests, token requests, user info requests and the processing of their responses, without Spring.

## Documentation

- [Release Notes](release-notes.html)

-----

Copyright &copy; 2026, [Sweden Connect](https://www.swedenconnect.se). Licensed under version 2.0 of the [Apache License](http://www.apache.org/licenses/LICENSE-2.0).
