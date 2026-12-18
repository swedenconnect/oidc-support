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
package se.swedenconnect.oidc.keys;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.swedenconnect.oidc.cache.CacheMode;
import se.swedenconnect.oidc.core.ClockSettings;
import se.swedenconnect.oidc.http.FetchError;
import se.swedenconnect.oidc.http.FetchException;
import se.swedenconnect.oidc.http.OidcHttpClient;

import java.net.URI;
import java.net.URISyntaxException;
import java.text.ParseException;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Gets the keys of a peer from its metadata, whether they are published as the {@code jwks} in the metadata or as
 * the JWK Set at its {@code jwks_uri}. The {@code jwks} is used when the metadata has one, and the {@code jwks_uri}
 * otherwise. When the keys hold both signing and encryption keys, every key must have a {@code use}.
 * <p>
 * When a token arrives with a {@code kid} that is not among the keys, {@link #refresh(PeerJwks, String, Map)} gets the
 * keys again from their source, but not sooner than a minimum time after they were last obtained, so that tokens with
 * made-up key identifiers cannot make the application fetch the keys again and again.
 * </p>
 * <p>
 * The {@code signed_jwks_uri} of OpenID Federation 1.0 is not resolved here.
 * </p>
 *
 * @author Martin Lindström
 */
public class JwksResolver {

  /** The default minimum time between two fetches of the keys of a peer after unknown key identifiers, 5 minutes. */
  public static final Duration DEFAULT_MIN_REFRESH_INTERVAL = Duration.ofMinutes(5);

  /** The logger. */
  private static final Logger log = LoggerFactory.getLogger(JwksResolver.class);

  /** Fetches the JWK Sets. */
  private final OidcHttpClient client;

  /** The minimum time between two fetches after unknown key identifiers. */
  private final Duration minRefreshInterval;

  /** The clock settings. */
  private final ClockSettings clockSettings;

  /**
   * Constructor.
   *
   * @param client fetches the JWK Sets
   * @param minRefreshInterval the minimum time between two fetches of the keys of a peer after unknown key
   *     identifiers, or {@code null} for {@link #DEFAULT_MIN_REFRESH_INTERVAL}
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   * @throws IllegalArgumentException if the minimum time is negative
   */
  public JwksResolver(final @NonNull OidcHttpClient client, final @Nullable Duration minRefreshInterval,
      final @Nullable ClockSettings clockSettings) throws IllegalArgumentException {
    this.client = Objects.requireNonNull(client, "client must not be null");
    this.minRefreshInterval = minRefreshInterval != null ? minRefreshInterval : DEFAULT_MIN_REFRESH_INTERVAL;
    if (this.minRefreshInterval.isNegative()) {
      throw new IllegalArgumentException("minRefreshInterval must not be negative");
    }
    this.clockSettings = clockSettings != null ? clockSettings : ClockSettings.defaults();
  }

  /**
   * Tells whether the metadata of a peer publishes keys that this resolver can get, that is, whether it has a
   * {@code jwks} or a {@code jwks_uri}.
   *
   * @param metadata the metadata
   * @return whether it publishes keys
   */
  public static boolean publishesKeys(final @NonNull Map<String, Object> metadata) {
    Objects.requireNonNull(metadata, "metadata must not be null");
    return metadata.get(JwksRepresentation.JWKS.getParameterName()) != null
        || metadata.get(JwksRepresentation.JWKS_URI.getParameterName()) != null;
  }

  /**
   * Gets the keys of a peer.
   *
   * @param peer the peer, for example, the issuer of an OpenID Provider, for messages and logging
   * @param metadata the metadata of the peer
   * @return the keys
   * @throws FetchException if the keys cannot be fetched, are not valid, or the metadata publishes none
   */
  public @NonNull PeerJwks resolve(final @NonNull String peer, final @NonNull Map<String, Object> metadata)
      throws FetchException {
    return this.resolve(peer, metadata, null);
  }

  /**
   * Gets the keys of a peer, with the given cache mode for a fetch from the {@code jwks_uri}.
   *
   * @param peer the peer, for example, the issuer of an OpenID Provider, for messages and logging
   * @param metadata the metadata of the peer
   * @param cacheMode the cache mode of the fetch, or {@code null} for the mode of the cache settings
   * @return the keys
   * @throws FetchException if the keys cannot be fetched, are not valid ({@link FetchError.Type#INVALID_RESPONSE}),
   *     or the metadata publishes none ({@link FetchError.Type#NO_ENDPOINT})
   */
  public @NonNull PeerJwks resolve(final @NonNull String peer, final @NonNull Map<String, Object> metadata,
      final @Nullable CacheMode cacheMode) throws FetchException {
    Objects.requireNonNull(peer, "peer must not be null");
    Objects.requireNonNull(metadata, "metadata must not be null");
    final JWKSet jwks = inlineJwks(peer, metadata);
    if (jwks != null) {
      return this.result(peer, jwks, JwksRepresentation.JWKS, null);
    }
    final URI jwksUri = jwksUri(peer, metadata);
    if (jwksUri != null) {
      return this.result(peer, this.client.jwks(jwksUri, peer, cacheMode), JwksRepresentation.JWKS_URI, jwksUri);
    }
    throw new FetchException(FetchError.noEndpoint("The metadata of %s publishes no keys".formatted(peer)));
  }

  /**
   * Gets the keys of a peer again from their source, after a token arrived with a key identifier that is not among
   * the current keys. If the current keys were obtained less than the minimum time ago, or the keys cannot be
   * obtained, the current keys are given.
   *
   * @param current the current keys
   * @param peer the peer, for messages and logging
   * @param metadata the metadata of the peer
   * @return the new keys, or the current keys
   */
  public @NonNull PeerJwks refresh(final @NonNull PeerJwks current, final @NonNull String peer,
      final @NonNull Map<String, Object> metadata) {
    Objects.requireNonNull(current, "current must not be null");
    if (this.clockSettings.now().isBefore(current.getObtained().plus(this.minRefreshInterval))) {
      log.debug("The keys of {} were obtained at {}, and are not fetched again yet", peer, current.getObtained());
      return current;
    }
    try {
      return this.resolve(peer, metadata, CacheMode.REFRESH);
    }
    catch (final FetchException e) {
      log.warn("The keys of {} could not be obtained again, the current keys are kept: {}", peer, e.getMessage());
      return current;
    }
  }

  /**
   * Checks the keys and makes the result.
   *
   * @param peer the peer
   * @param keys the keys
   * @param representation how they were published
   * @param uri the URL they were fetched from, or {@code null}
   * @return the result
   * @throws FetchException if the keys hold encryption keys and keys without {@code use}
   */
  private @NonNull PeerJwks result(final @NonNull String peer, final @NonNull JWKSet keys,
      final @NonNull JwksRepresentation representation, final @Nullable URI uri) throws FetchException {
    final boolean encryption = keys.getKeys().stream().anyMatch(k -> KeyUse.ENCRYPTION.equals(k.getKeyUse()));
    if (encryption && keys.getKeys().stream().anyMatch(k -> k.getKeyUse() == null)) {
      throw new FetchException(FetchError.invalidResponse(
          "The keys of %s have encryption keys and keys without use. Every key must then have use.".formatted(peer)));
    }
    if (log.isDebugEnabled()) {
      log.debug("Using the keys {} of {} from its {}{}", keys.getKeys().stream().map(JWK::getKeyID).toList(),
          peer, representation.getParameterName(), uri != null ? " at " + uri : "");
    }
    return new PeerJwks(keys, representation, uri, this.clockSettings.now());
  }

  /**
   * Gets the {@code jwks} of the metadata.
   *
   * @param peer the peer, for messages
   * @param metadata the metadata
   * @return the keys, or {@code null} if there is no {@code jwks}
   * @throws FetchException if the {@code jwks} is not a JWK Set of public keys
   */
  private static @Nullable JWKSet inlineJwks(final @NonNull String peer, final @NonNull Map<String, Object> metadata)
      throws FetchException {
    final Object value = metadata.get(JwksRepresentation.JWKS.getParameterName());
    if (value == null) {
      return null;
    }
    if (!(value instanceof final Map<?, ?> map)) {
      throw new FetchException(
          FetchError.invalidResponse("The jwks in the metadata of %s is not a JSON object".formatted(peer)));
    }
    final JWKSet jwks;
    final Map<String, Object> object = new LinkedHashMap<>();
    map.forEach((name, member) -> object.put(String.valueOf(name), member));
    try {
      jwks = JWKSet.parse(object);
    }
    catch (final ParseException e) {
      throw new FetchException(FetchError.invalidResponse(
          "The jwks in the metadata of %s is not a JWK Set: %s".formatted(peer, e.getMessage())), e);
    }
    for (final JWK key : jwks.getKeys()) {
      if (key.isPrivate()) {
        throw new FetchException(
            FetchError.invalidResponse("The jwks in the metadata of %s holds a private key".formatted(peer)));
      }
    }
    return jwks;
  }

  /**
   * Gets the {@code jwks_uri} of the metadata, which must use {@code https}.
   *
   * @param peer the peer, for messages
   * @param metadata the metadata
   * @return the URL, or {@code null} if the parameter is absent
   * @throws FetchException if the value is not an {@code https} URL
   */
  private static @Nullable URI jwksUri(final @NonNull String peer, final @NonNull Map<String, Object> metadata)
      throws FetchException {
    final Object value = metadata.get(JwksRepresentation.JWKS_URI.getParameterName());
    if (value == null) {
      return null;
    }
    try {
      final URI uri = new URI(String.valueOf(value));
      if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null || uri.getRawFragment() != null) {
        throw new URISyntaxException(String.valueOf(value), "not an https URL with a host and without a fragment");
      }
      return uri;
    }
    catch (final URISyntaxException e) {
      throw new FetchException(FetchError.noEndpoint(
          "The jwks_uri in the metadata of %s is not valid: %s".formatted(peer, e.getMessage())), e);
    }
  }

}
