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

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidc.core.ClockSettings;

import java.time.Duration;
import java.util.Objects;

/**
 * How values fetched from peers are cached.
 * <p>
 * A value is used until it expires. It expires at its own expiration time if it has one, otherwise at the time of
 * the fetch plus {@code defaultTimeToLive}. A JWK Set from a {@code jwks_uri} is kept for {@code jwksTimeToLive}
 * and a JSON document, for example, a discovery document, for {@code metadataTimeToLive}.
 * </p>
 * <p>
 * Before it expires, a value is refreshed by {@link CacheMode#USE_CACHE} when {@code refreshFactor} of its lifetime has
 * passed. A value is never refreshed sooner than {@code retryDelay} after it was fetched. After a failed fetch, no new
 * fetch is made for the same entry until {@code retryDelay} has passed, except in the refresh modes.
 * </p>
 *
 * @author Martin Lindström
 */
public final class CacheSettings {

  /** The default time a value without an expiration time is kept, 10 minutes. */
  public static final Duration DEFAULT_TIME_TO_LIVE = Duration.ofMinutes(10);

  /** The default time a JWK Set is kept, at most, 1 day. */
  public static final Duration DEFAULT_JWKS_TIME_TO_LIVE = Duration.ofDays(1);

  /** The default time a JSON document is kept, 1 day. */
  public static final Duration DEFAULT_METADATA_TIME_TO_LIVE = Duration.ofDays(1);

  /** The default share of the lifetime after which a value is refreshed, 0.5. */
  public static final double DEFAULT_REFRESH_FACTOR = 0.5;

  /** The default retry delay after a failed fetch, 60 seconds. */
  public static final Duration DEFAULT_RETRY_DELAY = Duration.ofSeconds(60);

  /** The cache store, or {@code null} for no caching. */
  private final @Nullable CacheStore store;

  /** The cache mode of fetches that give no mode of their own. */
  private final CacheMode mode;

  /** How long a value without an expiration time is kept. */
  private final Duration defaultTimeToLive;

  /** How long a JWK Set is kept, at most. */
  private final Duration jwksTimeToLive;

  /** How long a JSON document is kept. */
  private final Duration metadataTimeToLive;

  /** The share of a value's lifetime after which it is refreshed. */
  private final double refreshFactor;

  /** How long after a failed fetch a new fetch is made. */
  private final Duration retryDelay;

  /** The clock used for the cache times. */
  private final ClockSettings clockSettings;

  /**
   * Constructor.
   *
   * @param store the cache store, or {@code null} for no caching
   * @param mode the cache mode of fetches that give no mode of their own, or {@code null} for
   *     {@link CacheMode#USE_CACHE} when a store is given and {@link CacheMode#NO_CACHE} otherwise
   * @param defaultTimeToLive how long a value without an expiration time is kept, or {@code null} for
   *     {@link #DEFAULT_TIME_TO_LIVE}
   * @param jwksTimeToLive how long a JWK Set is kept, at most, or {@code null} for {@link #DEFAULT_JWKS_TIME_TO_LIVE}
   * @param metadataTimeToLive how long a JSON document is kept, or {@code null} for
   *     {@link #DEFAULT_METADATA_TIME_TO_LIVE}
   * @param refreshFactor the share of a value's lifetime after which it is refreshed, or {@code null} for
   *     {@link #DEFAULT_REFRESH_FACTOR}
   * @param retryDelay how long after a failed fetch a new fetch is made, or {@code null} for
   *     {@link #DEFAULT_RETRY_DELAY}
   * @param clockSettings the clock used for the cache times, or {@code null} for {@link ClockSettings#defaults()}
   * @throws IllegalArgumentException if a duration is not positive, the refresh factor is not greater than 0 and at
   *     most 1, or the mode uses the cache and no store is given
   */
  public CacheSettings(final @Nullable CacheStore store, final @Nullable CacheMode mode,
      final @Nullable Duration defaultTimeToLive, final @Nullable Duration jwksTimeToLive,
      final @Nullable Duration metadataTimeToLive, final @Nullable Double refreshFactor,
      final @Nullable Duration retryDelay, final @Nullable ClockSettings clockSettings) {
    this.store = store;
    this.mode = mode != null ? mode : store != null ? CacheMode.USE_CACHE : CacheMode.NO_CACHE;
    this.defaultTimeToLive = checkPositive(defaultTimeToLive, DEFAULT_TIME_TO_LIVE, "defaultTimeToLive");
    this.jwksTimeToLive = checkPositive(jwksTimeToLive, DEFAULT_JWKS_TIME_TO_LIVE, "jwksTimeToLive");
    this.metadataTimeToLive = checkPositive(metadataTimeToLive, DEFAULT_METADATA_TIME_TO_LIVE, "metadataTimeToLive");
    this.refreshFactor = refreshFactor != null ? refreshFactor : DEFAULT_REFRESH_FACTOR;
    if (!(this.refreshFactor > 0 && this.refreshFactor <= 1)) {
      throw new IllegalArgumentException("refreshFactor must be greater than 0 and at most 1");
    }
    this.retryDelay = checkPositive(retryDelay, DEFAULT_RETRY_DELAY, "retryDelay");
    this.clockSettings = clockSettings != null ? clockSettings : ClockSettings.defaults();
    if (store == null && this.mode != CacheMode.NO_CACHE) {
      throw new IllegalArgumentException("A cache store is required when the cache is used");
    }
  }

  /**
   * Gives settings with no caching.
   *
   * @return the settings
   */
  public static @NonNull CacheSettings none() {
    return new CacheSettings(null, null, null, null, null, null, null, null);
  }

  /**
   * Gives settings that cache in the given store, with the default times.
   *
   * @param store the cache store
   * @param clockSettings the clock used for the cache times, or {@code null} for {@link ClockSettings#defaults()}
   * @return the settings
   */
  public static @NonNull CacheSettings of(final @NonNull CacheStore store,
      final @Nullable ClockSettings clockSettings) {
    return new CacheSettings(Objects.requireNonNull(store, "store must not be null"), null, null, null, null, null,
        null, clockSettings);
  }

  /**
   * Gives the cache store.
   *
   * @return the cache store, or {@code null} for no caching
   */
  public @Nullable CacheStore store() {
    return this.store;
  }

  /**
   * Gives the cache mode of fetches that give no mode of their own.
   *
   * @return the cache mode
   */
  public @NonNull CacheMode mode() {
    return this.mode;
  }

  /**
   * Gives how long a value without an expiration time is kept.
   *
   * @return the time to live
   */
  public @NonNull Duration defaultTimeToLive() {
    return this.defaultTimeToLive;
  }

  /**
   * Gives how long a JWK Set is kept, at most.
   *
   * @return the time to live
   */
  public @NonNull Duration jwksTimeToLive() {
    return this.jwksTimeToLive;
  }

  /**
   * Gives how long a JSON document, such as a discovery document, is kept.
   *
   * @return the time to live
   */
  public @NonNull Duration metadataTimeToLive() {
    return this.metadataTimeToLive;
  }

  /**
   * Gives the share of a value's lifetime after which it is refreshed.
   *
   * @return the refresh factor, greater than 0 and at most 1
   */
  public double refreshFactor() {
    return this.refreshFactor;
  }

  /**
   * Gives how long after a failed fetch a new fetch is made. It is also the shortest time between two fetches of the
   * same value.
   *
   * @return the retry delay
   */
  public @NonNull Duration retryDelay() {
    return this.retryDelay;
  }

  /**
   * Gives the clock used for the cache times.
   *
   * @return the clock settings
   */
  public @NonNull ClockSettings clockSettings() {
    return this.clockSettings;
  }

  /**
   * Checks that a duration is positive.
   *
   * @param duration the duration, or {@code null} for the default
   * @param defaultValue the default
   * @param name the name, for messages
   * @return the duration, or the default
   * @throws IllegalArgumentException if the duration is not positive
   */
  private static @NonNull Duration checkPositive(final @Nullable Duration duration,
      final @NonNull Duration defaultValue, final @NonNull String name) {
    if (duration == null) {
      return defaultValue;
    }
    if (!duration.isPositive()) {
      throw new IllegalArgumentException(name + " must be positive");
    }
    return duration;
  }

}
