![Logo](docs/images/sweden-connect.png)


# Sweden Connect OpenID Connect Support

![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg) ![Maven Central](https://img.shields.io/maven-central/v/se.swedenconnect.oidc/oidc-support-parent.svg)

This repository comprises Java libraries for [OpenID Connect](https://openid.net/developers/specs/), usable by both Relying Parties and OpenID Providers.

The libraries extend the Nimbus OAuth 2.0 SDK, build and represent metadata, build OpenID Connect objects, handle keys, and give Relying Parties support for authentication, token, and user info requests, and the processing of their responses, without Spring.

-----

## About

The repository comprises the following modules:

- [nimbus-oidc-addons](nimbus-oidc-addons) - Extensions to the Nimbus OAuth 2.0 SDK for OpenID Connect: metadata builders and metadata classes.

- [oidc-support](oidc-support) - Generic OpenID Connect support for Relying Parties and OpenID Providers: builders of OpenID Connect objects, key handling, and the HTTP client and cache for fetching from peers.

- [oidc-rp-support](oidc-rp-support) - Relying Party support: authentication requests, token requests, user info requests, and the processing of their responses, without Spring.

- [oidc-op-support](oidc-op-support) - OpenID Provider support: building ID tokens and user info responses, without Spring.

- [oidc-spring-support](oidc-spring-support) - Spring implementations of the HTTP client and the cache: an HTTP transport on Spring's `RestClient`, and cache stores on Spring's cache support and on Spring Data Redis.

## Documentation

See [https://docs.swedenconnect.se/oidc-support](https://docs.swedenconnect.se/oidc-support/) for documentation.

Also, see the [Release Notes](https://docs.swedenconnect.se/oidc-support/release-notes.html).

-----

Copyright &copy; 2026, [Sweden Connect](https://www.swedenconnect.se). Licensed under version 2.0 of the [Apache License](http://www.apache.org/licenses/LICENSE-2.0).
