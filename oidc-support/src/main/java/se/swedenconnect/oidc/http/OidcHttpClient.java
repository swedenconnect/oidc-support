/*
 * Copyright 2026 Sweden Connect
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package se.swedenconnect.oidc.http;

import com.nimbusds.jose.jwk.JWKSet;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidc.cache.CacheMode;
import se.swedenconnect.oidc.cache.CacheSettings;
import se.swedenconnect.oidc.cache.CacheStore;
import se.swedenconnect.oidc.cache.FetchCache;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Objects;

/**
 * The HTTP client for fetching from OpenID Connect peers, for example, the keys at an OpenID Provider's
 * {@code jwks_uri}, with caching.
 * <p>
 * It is created from an {@link HttpTransport} and {@link CacheSettings}, or from a {@link RequestExecutor} that is
 * shared with other clients, so that they use the same HTTP settings and cache.
 * </p>
 *
 * @author Martin Lindström
 */
public class OidcHttpClient {

  /** The label of the endpoint {@code jwks_uri}. */
  public static final String JWKS_URI = "jwks_uri";

  /** The content type of JSON. */
  private static final String JSON_CONTENT_TYPE = "application/json";

  /** The content type of a JWK Set (RFC 7517, Section 8.5.1). */
  private static final String JWK_SET_CONTENT_TYPE = "application/jwk-set+json";

  /** The request executor. */
  private final RequestExecutor requestExecutor;

  /** The cache of JWK Sets, or {@code null} if there is no cache store. */
  private final @Nullable FetchCache<JWKSet> jwkSets;

  /** The cache of JSON objects, or {@code null} if there is no cache store. */
  private final @Nullable FetchCache<Map<String, Object>> jsonObjects;

  /**
   * Creates a client on the given transport.
   *
   * @param transport the transport
   * @param cacheSettings the cache settings, or {@code null} for {@link CacheSettings#none()}
   */
  public OidcHttpClient(final @NonNull HttpTransport transport, final @Nullable CacheSettings cacheSettings) {
    this(new RequestExecutor(transport, cacheSettings, null));
  }

  /**
   * Creates a client on the given request executor.
   *
   * @param requestExecutor the request executor
   */
  public OidcHttpClient(final @NonNull RequestExecutor requestExecutor) {
    this.requestExecutor = Objects.requireNonNull(requestExecutor, "requestExecutor must not be null");
    final CacheStore store = requestExecutor.getCacheSettings().store();
    this.jwkSets = store != null ? FetchCache.jwkSets(store, requestExecutor.getCacheSettings().clockSettings()) : null;
    this.jsonObjects = store != null
        ? FetchCache.jsonObjects(store, requestExecutor.getCacheSettings().clockSettings())
        : null;
  }

  /**
   * Gives the request executor.
   *
   * @return the request executor
   */
  public @NonNull RequestExecutor getRequestExecutor() {
    return this.requestExecutor;
  }

  /**
   * Fetches the JWK Set at a {@code jwks_uri}, with the cache mode of the cache settings. It is cached for
   * {@link CacheSettings#jwksTimeToLive()}.
   *
   * @param jwksUri the URL, which must be an {@code https} URL
   * @param peer the peer that publishes the keys, for example, the issuer of an OpenID Provider, or {@code null} if it
   *     is not known
   * @return the JWK Set, with public keys only
   * @throws FetchException if the JWK Set cannot be fetched, or the response is not a JWK Set of public keys
   * @throws IllegalArgumentException if the URL is not an {@code https} URL with a host and without a fragment
   */
  public @NonNull JWKSet jwks(final @NonNull URI jwksUri, final @Nullable String peer)
      throws FetchException, IllegalArgumentException {
    return this.jwks(jwksUri, peer, null);
  }

  /**
   * Fetches the JWK Set at a {@code jwks_uri}. It is cached for {@link CacheSettings#jwksTimeToLive()}.
   *
   * @param jwksUri the URL, which must be an {@code https} URL
   * @param peer the peer that publishes the keys, for example, the issuer of an OpenID Provider, or {@code null} if it
   *     is not known
   * @param cacheMode the cache mode, or {@code null} for the mode of the cache settings, for example,
   *     {@link CacheMode#REFRESH} to get the keys again after a token with an unknown {@code kid}
   * @return the JWK Set, with public keys only
   * @throws FetchException if the JWK Set cannot be fetched, or the response is not a JWK Set of public keys
   * @throws IllegalArgumentException if the URL is not an {@code https} URL with a host and without a fragment
   */
  public @NonNull JWKSet jwks(final @NonNull URI jwksUri, final @Nullable String peer,
      final @Nullable CacheMode cacheMode) throws FetchException, IllegalArgumentException {
    final URI uri = checkUri(jwksUri);
    final RequestLabel label = new RequestLabel(JWKS_URI, peer);
    return this.requestExecutor.fetch(FetchRequest.builder(label, uri,
            () -> RequestExecutor.parse(uri,
                this.requestExecutor.get(uri, label, JSON_CONTENT_TYPE, JWK_SET_CONTENT_TYPE),
                FetchCache::parsePublicJwkSet))
        .cache(this.jwkSets)
        .cacheMode(cacheMode)
        .expirationTime(value -> this.expirationTime(this.requestExecutor.getCacheSettings().jwksTimeToLive()))
        .build());
  }

  /**
   * Fetches a JSON object, for example, a discovery document, with the cache mode of the cache settings. It is cached
   * for {@link CacheSettings#metadataTimeToLive()}.
   *
   * @param uri the URL, which must be an {@code https} URL
   * @param label what the request is for
   * @return the JSON object, which cannot be modified at the top level
   * @throws FetchException if the document cannot be fetched, or the response is not a JSON object
   * @throws IllegalArgumentException if the URL is not an {@code https} URL with a host and without a fragment
   */
  public @NonNull Map<String, Object> json(final @NonNull URI uri, final @NonNull RequestLabel label)
      throws FetchException, IllegalArgumentException {
    return this.json(uri, label, null);
  }

  /**
   * Fetches a JSON object, for example, a discovery document. It is cached for
   * {@link CacheSettings#metadataTimeToLive()}.
   *
   * @param uri the URL, which must be an {@code https} URL
   * @param label what the request is for
   * @param cacheMode the cache mode, or {@code null} for the mode of the cache settings
   * @return the JSON object, which cannot be modified at the top level
   * @throws FetchException if the document cannot be fetched, or the response is not a JSON object
   * @throws IllegalArgumentException if the URL is not an {@code https} URL with a host and without a fragment
   */
  public @NonNull Map<String, Object> json(final @NonNull URI uri, final @NonNull RequestLabel label,
      final @Nullable CacheMode cacheMode) throws FetchException, IllegalArgumentException {
    final URI checked = checkUri(uri);
    Objects.requireNonNull(label, "label must not be null");
    return this.requestExecutor.fetch(FetchRequest.builder(label, checked,
            () -> RequestExecutor.parse(checked, this.requestExecutor.get(checked, label, JSON_CONTENT_TYPE),
                FetchCache::parseJsonObject))
        .cache(this.jsonObjects)
        .cacheMode(cacheMode)
        .expirationTime(value -> this.expirationTime(this.requestExecutor.getCacheSettings().metadataTimeToLive()))
        .build());
  }

  /**
   * Gives the expiration time of a value fetched now.
   *
   * @param timeToLive how long the value is kept
   * @return the expiration time
   */
  private @NonNull Instant expirationTime(final @NonNull Duration timeToLive) {
    return this.requestExecutor.getCacheSettings().clockSettings().now().plus(timeToLive);
  }

  /**
   * Checks that a URL given by the caller uses the {@code https} scheme, has a host, and has no fragment.
   *
   * @param uri the URL
   * @return the URL
   * @throws IllegalArgumentException if the URL is not valid
   */
  private static @NonNull URI checkUri(final @NonNull URI uri) throws IllegalArgumentException {
    Objects.requireNonNull(uri, "uri must not be null");
    if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null) {
      throw new IllegalArgumentException("%s must be an https URL with a host".formatted(uri));
    }
    if (uri.getRawFragment() != null) {
      throw new IllegalArgumentException("%s must not have a fragment".formatted(uri));
    }
    return uri;
  }

}
