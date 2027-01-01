![Logo](images/sweden-connect.png)

# HTTP Client and Cache

![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)

-----

This page covers the HTTP client and the cache that the libraries use for requests to peers, for example, to get JWK Sets and discovery documents.

## Table of Contents

1. [**The HTTP Client**](#the-http-client)

    1.1. [Transports](#transports)

    1.2. [Errors](#errors)

    1.3. [Logging and Monitoring](#logging-and-monitoring)

2. [**The Cache**](#the-cache)

    2.1. [Cache Settings](#cache-settings)

    2.2. [Cache Modes](#cache-modes)

    2.3. [Cache Stores](#cache-stores)

<a name="the-http-client"></a>
## 1. The HTTP Client

All requests to peers go through [OidcHttpClient](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/http/OidcHttpClient.java). The HTTP support of the Nimbus SDK is not used. The client fetches the JWK Set at a `jwks_uri` and JSON documents, such as discovery documents, and caches them. Only `https` URLs are accepted.

```java
final OidcHttpClient client = new OidcHttpClient(new JavaHttpTransport(),
    CacheSettings.of(new InMemoryCacheStore(null), null));

final JWKSet keys = client.jwks(URI.create("https://op.example.com/jwks"), "https://op.example.com");
```

The client is built on a [RequestExecutor](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/http/RequestExecutor.java), which sends the requests, checks the responses, and holds the cache logic. Several clients and other code that sends requests to peers can share one request executor and so its HTTP settings and its cache.

<a name="transports"></a>
### 1.1. Transports

An [HttpTransport](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/http/HttpTransport.java) sends the requests with an HTTP library. There are three implementations.

| Transport | HTTP library | Module |
| :--- | :--- | :--- |
| [JavaHttpTransport](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/http/JavaHttpTransport.java) | The HTTP client of the JDK | `oidc-support` |
| [ApacheHttpTransport](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/http/ApacheHttpTransport.java) | Apache HttpClient 5, an optional dependency that the application adds | `oidc-support` |
| [RestClientHttpTransport](https://github.com/swedenconnect/oidc-support/blob/main/oidc-spring-support/src/main/java/se/swedenconnect/oidc/spring/http/RestClientHttpTransport.java) | Spring's `RestClient`, set up the way Spring Boot sets up its HTTP clients | `oidc-spring-support` |

Each transport has a builder for the timeouts and the TLS settings. The TLS settings are a trust store, an `SSLContext`, turning off host name verification, or trusting all servers, which is meant for tests. A transport can also be created on an HTTP client that the application has configured itself. The transports of `oidc-support` follow redirects, except from `https` to `http`.

<a name="errors"></a>
### 1.2. Errors

A failed fetch gives a [FetchException](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/http/FetchException.java) with a [FetchError](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/http/FetchError.java), which tells the kind of failure, such as an HTTP status that is not a success, a timeout, a connection error, or a response that cannot be used. For an error response with an `error` member, the `error` value is kept. Like the other checked exceptions of the libraries, [FetchException](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/http/FetchException.java) extends [OidcException](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/core/OidcException.java) and has an error code, for example, `error.oidc.fetch-timeout`, which tells the kind of failure in an audit log. The codes are listed in [ErrorCodes](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/core/ErrorCodes.java), which also gives the code of any exception.

<a name="logging-and-monitoring"></a>
### 1.3. Logging and Monitoring

Each request is logged at DEBUG. At TRACE, the request is logged before it is sent and the response when it arrives, with JSON pretty-printed and JWTs decoded.

A [FetchListener](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/http/FetchListener.java) given to the request executor is told about each request with its outcome and duration, and about cached values used after a failed fetch. A listener given to a cache store is told when the store is full or holds an entry that cannot be read. The Spring transport also records Micrometer observations, see [HttpRequestObservationConvention](https://github.com/swedenconnect/oidc-support/blob/main/oidc-spring-support/src/main/java/se/swedenconnect/oidc/spring/http/HttpRequestObservationConvention.java).

<a name="the-cache"></a>
## 2. The Cache

<a name="cache-settings"></a>
### 2.1. Cache Settings

[CacheSettings](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/cache/CacheSettings.java) give the cache store, the default cache mode, and the times. Without a store, nothing is cached.

A value is kept until it expires. A JWK Set is kept for one day and a JSON document for one day, by default. Before a value expires, it is fetched again when half of its lifetime has passed, so that the application seldom waits for a peer. When a fetch fails, the peer is not asked again for 60 seconds, and a cached value that has not expired is used meanwhile.

<a name="cache-modes"></a>
### 2.2. Cache Modes

The [CacheMode](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/cache/CacheMode.java) of the settings applies to all fetches, and a fetch can give another mode. The application uses `REFRESH`, for example, to get the keys of a peer again when a token is signed with a key that is not among the cached keys.

| Mode | Behaviour |
| :--- | :--- |
| `USE_CACHE` | A cached value is used, and fetched again when it is due for refresh. |
| `REFRESH` | The value is always fetched, and replaces the cached value. |
| `REFRESH_WITH_FALLBACK` | The value is always fetched, and the cached value is used if the fetch fails. |
| `NO_CACHE` | The cache is not used. |

<a name="cache-stores"></a>
### 2.3. Cache Stores

A [CacheStore](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/cache/CacheStore.java) holds the cached values. [InMemoryCacheStore](https://github.com/swedenconnect/oidc-support/blob/main/oidc-support/src/main/java/se/swedenconnect/oidc/cache/InMemoryCacheStore.java) keeps them in memory, with a maximum number of entries. The `oidc-spring-support` module has stores on Spring's cache support, [SpringCacheStore](https://github.com/swedenconnect/oidc-support/blob/main/oidc-spring-support/src/main/java/se/swedenconnect/oidc/spring/cache/SpringCacheStore.java), and on Spring Data Redis, [RedisCacheStore](https://github.com/swedenconnect/oidc-support/blob/main/oidc-spring-support/src/main/java/se/swedenconnect/oidc/spring/cache/RedisCacheStore.java), for a cache that is shared by several instances of an application.

-----

Copyright &copy; 2026, [Sweden Connect](https://www.swedenconnect.se). Licensed under version 2.0 of the [Apache License](http://www.apache.org/licenses/LICENSE-2.0).
