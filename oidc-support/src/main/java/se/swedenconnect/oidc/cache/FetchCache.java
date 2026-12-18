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
package se.swedenconnect.oidc.cache;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.util.JSONObjectUtils;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.swedenconnect.oidc.core.ClockSettings;
import se.swedenconnect.oidc.http.FetchError;

import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.Map;
import java.util.Objects;
import java.util.function.Function;

/**
 * Caches fetched values of one type in a {@link CacheStore}, and parses them when they are read.
 * <p>
 * The key is the URL of the request that gave the value, so a store can hold values of all types. An expired value is
 * never returned, and a value that cannot be parsed is treated as missing. Expiry is checked with the clock of the
 * {@link ClockSettings}. Signatures are not verified when a value is read, but before the value is cached.
 * </p>
 * <p>
 * A failed fetch is recorded with {@link #recordError(String, FetchError, Duration)}, so that the source is not asked
 * again until a retry delay has passed.
 * </p>
 *
 * @param <T> the type of the cached values
 * @author Martin Lindström
 */
public class FetchCache<T> {

  /** The logger. */
  private static final Logger log = LoggerFactory.getLogger(FetchCache.class);

  /** The parser of JWK Sets, one instance so that parsed values are shared between caches. */
  private static final ValueParser<JWKSet> JWK_SET_PARSER = FetchCache::parsePublicJwkSet;

  /** The parser of JSON objects, one instance so that parsed values are shared between caches. */
  private static final ValueParser<Map<String, Object>> JSON_OBJECT_PARSER = FetchCache::parseJsonObject;

  /** The store. */
  private final CacheStore store;

  /** The clock settings. */
  private final ClockSettings clockSettings;

  /** Parses a stored string into a value. */
  private final ValueParser<T> parser;

  /** Writes a value to the string that is stored. */
  private final Function<T, String> serializer;

  /**
   * Parses a stored string into a value.
   *
   * @param <T> the type of the value
   */
  @FunctionalInterface
  public interface ValueParser<T> {

    /**
     * Parses a stored string.
     *
     * @param value the stored string
     * @return the value
     * @throws ParseException if the string cannot be parsed
     */
    @NonNull T parse(final @NonNull String value) throws ParseException;
  }

  /**
   * Constructor.
   *
   * @param store the store
   * @param parser parses a stored string into a value
   * @param serializer writes a value to the string that is stored
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   */
  public FetchCache(final @NonNull CacheStore store, final @NonNull ValueParser<T> parser,
      final @NonNull Function<T, String> serializer, final @Nullable ClockSettings clockSettings) {
    this.store = Objects.requireNonNull(store, "store must not be null");
    this.clockSettings = clockSettings != null ? clockSettings : ClockSettings.defaults();
    this.parser = Objects.requireNonNull(parser, "parser must not be null");
    this.serializer = Objects.requireNonNull(serializer, "serializer must not be null");
  }

  /**
   * Creates a cache for JWK Sets with public keys only, for example, fetched from a {@code jwks_uri}. The sets are
   * stored as JSON.
   *
   * @param store the store
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   * @return the cache
   */
  public static @NonNull FetchCache<JWKSet> jwkSets(final @NonNull CacheStore store,
      final @Nullable ClockSettings clockSettings) {
    return new FetchCache<>(store, JWK_SET_PARSER, jwkSet -> jwkSet.toString(true), clockSettings);
  }

  /**
   * Creates a cache for JSON objects, for example, discovery documents.
   *
   * @param store the store
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   * @return the cache
   */
  public static @NonNull FetchCache<Map<String, Object>> jsonObjects(final @NonNull CacheStore store,
      final @Nullable ClockSettings clockSettings) {
    return new FetchCache<>(store, JSON_OBJECT_PARSER, JSONObjectUtils::toJSONString, clockSettings);
  }

  /**
   * Parses a JWK Set that must hold public keys only.
   *
   * @param value the JSON
   * @return the JWK Set
   * @throws ParseException if the value is not a JWK Set, or holds a private key
   */
  public static @NonNull JWKSet parsePublicJwkSet(final @NonNull String value) throws ParseException {
    final JWKSet jwkSet = JWKSet.parse(value);
    for (final JWK key : jwkSet.getKeys()) {
      if (key.isPrivate()) {
        throw new ParseException("The JWK Set holds a private key (kid %s)".formatted(key.getKeyID()), 0);
      }
    }
    return jwkSet;
  }

  /**
   * Parses a JSON object.
   *
   * @param value the JSON
   * @return the object, which cannot be modified at the top level
   * @throws ParseException if the value is not a JSON object
   */
  public static @NonNull Map<String, Object> parseJsonObject(final @NonNull String value) throws ParseException {
    try {
      return Collections.unmodifiableMap(com.nimbusds.oauth2.sdk.util.JSONObjectUtils.parse(value));
    }
    catch (final com.nimbusds.oauth2.sdk.ParseException e) {
      final ParseException parseException = new ParseException("Not a JSON object: " + e.getMessage(), 0);
      parseException.initCause(e);
      throw parseException;
    }
  }

  /**
   * Gets a value with its metadata.
   * <p>
   * The value is missing from the result if it has expired or cannot be parsed, while the entry still holds a last
   * error whose retry time has not passed. An entry that cannot be parsed is not removed. The next successful fetch
   * replaces it.
   * </p>
   *
   * @param key the key
   * @return the value with its metadata, or {@code null} if there is neither a valid value nor a last error
   */
  public @Nullable CachedValue<T> get(final @NonNull String key) {
    final CacheEntry entry = this.store.get(Objects.requireNonNull(key, "key must not be null"));
    if (entry == null) {
      return null;
    }
    final Instant now = this.clockSettings.now();
    final CacheEntryMetadata metadata = entry.metadata();
    if (metadata.isExpired(now)) {
      this.store.remove(key);
      return null;
    }
    final T value = metadata.isValueExpired(now) ? null : this.parse(key, entry);
    if (value == null && metadata.lastError() == null) {
      return null;
    }
    return new CachedValue<>(value, metadata);
  }

  /**
   * Stores a value that was just fetched. The time of the last successful fetch is set to now, and any last error is
   * cleared. A value that has already expired is not stored, and an existing entry for the key is then removed.
   *
   * @param key the key
   * @param value the value
   * @param expirationTime the time when the value expires, or {@code null} if it does not expire
   */
  public void put(final @NonNull String key, final @NonNull T value, final @Nullable Instant expirationTime) {
    Objects.requireNonNull(key, "key must not be null");
    Objects.requireNonNull(value, "value must not be null");
    final CacheEntryMetadata metadata = CacheEntryMetadata.fetched(expirationTime, this.clockSettings.now());
    if (metadata.isExpired(Objects.requireNonNull(metadata.lastFetched()))) {
      this.store.remove(key);
      return;
    }
    final CacheEntry entry = new CacheEntry(this.serializer.apply(value), metadata);
    entry.setParsedValue(this.parser, value);
    this.store.put(key, entry);
  }

  /**
   * Records a failed fetch, so that no new fetch is made until the retry delay has passed. If the entry has a valid
   * value, only the last error is written and the value is kept. Otherwise an entry with only the last error is
   * written.
   *
   * @param key the key
   * @param error the error of the failed fetch
   * @param retryDelay the time to wait before a new fetch is made
   * @throws IllegalArgumentException if {@code retryDelay} is not positive
   */
  public void recordError(final @NonNull String key, final @NonNull FetchError error,
      final @NonNull Duration retryDelay) {
    Objects.requireNonNull(key, "key must not be null");
    Objects.requireNonNull(error, "error must not be null");
    if (!Objects.requireNonNull(retryDelay, "retryDelay must not be null").isPositive()) {
      throw new IllegalArgumentException("retryDelay must be positive");
    }
    final Instant now = this.clockSettings.now();
    this.store.putLastError(key, new CacheEntryMetadata.LastError(error, now, now.plus(retryDelay)));
  }

  /**
   * Removes a value.
   *
   * @param key the key
   */
  public void remove(final @NonNull String key) {
    this.store.remove(key);
  }

  /**
   * Parses the value of an entry, or gives the value that was parsed before.
   *
   * @param key the key, for logging
   * @param entry the entry, which has a value
   * @return the parsed value, or {@code null} if the value cannot be parsed
   */
  private @Nullable T parse(final @NonNull String key, final @NonNull CacheEntry entry) {
    @SuppressWarnings("unchecked") final T parsed = (T) entry.getParsedValue(this.parser);
    if (parsed != null) {
      return parsed;
    }
    try {
      final T value = this.parser.parse(Objects.requireNonNull(entry.value()));
      entry.setParsedValue(this.parser, value);
      return value;
    }
    catch (final ParseException e) {
      log.warn("Cache entry '{}' cannot be parsed and is not used: {}", key, e.getMessage());
      return null;
    }
  }

}
