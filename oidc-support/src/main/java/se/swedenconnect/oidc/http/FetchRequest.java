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

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidc.cache.CacheMode;
import se.swedenconnect.oidc.cache.FetchCache;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.function.BiConsumer;
import java.util.function.Function;
import java.util.function.Predicate;

/**
 * A fetch to be made by {@link RequestExecutor#fetch(FetchRequest)}, with what is fetched, how, and how the value is
 * cached.
 *
 * @param <T> the type of the value
 * @author Martin Lindström
 */
public final class FetchRequest<T> {

  /**
   * Fetches the value, for example, with {@link RequestExecutor#get(URI, RequestLabel, String...)} and a parser.
   *
   * @param <T> the type of the value
   */
  @FunctionalInterface
  public interface Fetch<T> {

    /**
     * Fetches the value.
     *
     * @return the value
     * @throws FetchException if the value cannot be fetched
     */
    @NonNull T fetch() throws FetchException;
  }

  /** What the request is for. */
  private final RequestLabel label;

  /** The URL that is called. */
  private final URI uri;

  /** Fetches the value. */
  private final Fetch<T> fetch;

  /** The cache for the type of value, or {@code null} if the value is not cached. */
  private final @Nullable FetchCache<T> cache;

  /** The cache key. */
  private final String cacheKey;

  /** The cache mode, or {@code null} for the mode of the cache settings. */
  private final @Nullable CacheMode cacheMode;

  /** Gives the expiration time of a fetched value, {@code null} if it does not expire. */
  private final Function<T, @Nullable Instant> expirationTime;

  /** Gives the start of the lifetime of a value, {@code null} for the time of the fetch. */
  private final Function<T, @Nullable Instant> issueTime;

  /** How long after a fetch a value that does not expire is refreshed, or {@code null} for never. */
  private final @Nullable Duration refreshPeriod;

  /** Tells whether a cached value can be used. */
  private final Predicate<T> usable;

  /** Told when a fetched value replaces a cached value, or {@code null}. */
  private final @Nullable BiConsumer<T, T> replaced;

  /**
   * Constructor.
   *
   * @param label what the request is for
   * @param uri the URL that is called
   * @param fetch fetches the value
   * @param cache the cache for the type of value, or {@code null} if the value is not cached
   * @param cacheKey the cache key, or {@code null} for the URL
   * @param cacheMode the cache mode, or {@code null} for the mode of the cache settings
   * @param expirationTime the function that gives the expiration time of a fetched value, which gives {@code null}
   *     for a value that does not expire, or {@code null} if values never expire
   * @param issueTime the function that gives the start of the lifetime of a value, used to decide when it is
   *     refreshed, which gives {@code null} for the time of the fetch, or {@code null} to always use the time of the
   *     fetch
   * @param refreshPeriod how long after a fetch a value that does not expire is refreshed, or {@code null} for never
   * @param usable tells whether a cached value can be used for this fetch, or {@code null} for any value
   * @param replaced told with the cached value and the new value when a fetched value replaces a cached value, or
   *     {@code null}
   */
  public FetchRequest(final @NonNull RequestLabel label, final @NonNull URI uri, final @NonNull Fetch<T> fetch,
      final @Nullable FetchCache<T> cache, final @Nullable String cacheKey, final @Nullable CacheMode cacheMode,
      final @Nullable Function<T, @Nullable Instant> expirationTime,
      final @Nullable Function<T, @Nullable Instant> issueTime, final @Nullable Duration refreshPeriod,
      final @Nullable Predicate<T> usable, final @Nullable BiConsumer<T, T> replaced) {
    this.label = Objects.requireNonNull(label, "label must not be null");
    this.uri = Objects.requireNonNull(uri, "uri must not be null");
    this.fetch = Objects.requireNonNull(fetch, "fetch must not be null");
    this.cache = cache;
    this.cacheKey = cacheKey != null ? cacheKey : uri.toString();
    this.cacheMode = cacheMode;
    this.expirationTime = expirationTime != null ? expirationTime : value -> null;
    this.issueTime = issueTime != null ? issueTime : value -> null;
    this.refreshPeriod = refreshPeriod;
    this.usable = usable != null ? usable : value -> true;
    this.replaced = replaced;
  }

  /**
   * Creates a builder.
   *
   * @param <T> the type of the value
   * @param label what the request is for
   * @param uri the URL that is called
   * @param fetch fetches the value
   * @return the builder
   */
  public static <T> @NonNull Builder<T> builder(final @NonNull RequestLabel label, final @NonNull URI uri,
      final @NonNull Fetch<T> fetch) {
    return new Builder<>(label, uri, fetch);
  }

  /**
   * Gives what the request is for.
   *
   * @return the label
   */
  public @NonNull RequestLabel getLabel() {
    return this.label;
  }

  /**
   * Gives the URL that is called.
   *
   * @return the URL
   */
  public @NonNull URI getUri() {
    return this.uri;
  }

  /**
   * Gives the function that fetches the value.
   *
   * @return the fetch
   */
  public @NonNull Fetch<T> getFetch() {
    return this.fetch;
  }

  /**
   * Gives the cache for the type of value.
   *
   * @return the cache, or {@code null} if the value is not cached
   */
  public @Nullable FetchCache<T> getCache() {
    return this.cache;
  }

  /**
   * Gives the cache key.
   *
   * @return the cache key
   */
  public @NonNull String getCacheKey() {
    return this.cacheKey;
  }

  /**
   * Gives the cache mode.
   *
   * @return the cache mode, or {@code null} for the mode of the cache settings
   */
  public @Nullable CacheMode getCacheMode() {
    return this.cacheMode;
  }

  /**
   * Gives the function that gives the expiration time of a fetched value.
   *
   * @return the function, which gives {@code null} for a value that does not expire
   */
  public @NonNull Function<T, @Nullable Instant> getExpirationTime() {
    return this.expirationTime;
  }

  /**
   * Gives the function that gives the start of the lifetime of a value.
   *
   * @return the function, which gives {@code null} for the time of the fetch
   */
  public @NonNull Function<T, @Nullable Instant> getIssueTime() {
    return this.issueTime;
  }

  /**
   * Gives how long after a fetch a value that does not expire is refreshed.
   *
   * @return the refresh period, or {@code null} for never
   */
  public @Nullable Duration getRefreshPeriod() {
    return this.refreshPeriod;
  }

  /**
   * Gives the function that tells whether a cached value can be used.
   *
   * @return the predicate
   */
  public @NonNull Predicate<T> getUsable() {
    return this.usable;
  }

  /**
   * Gives the function that is told when a fetched value replaces a cached value.
   *
   * @return the function, or {@code null}
   */
  public @Nullable BiConsumer<T, T> getReplaced() {
    return this.replaced;
  }

  /**
   * Builder for {@link FetchRequest}.
   *
   * @param <T> the type of the value
   */
  public static final class Builder<T> {

    /** What the request is for. */
    private final RequestLabel label;

    /** The URL that is called. */
    private final URI uri;

    /** Fetches the value. */
    private final Fetch<T> fetch;

    /** The cache. */
    private @Nullable FetchCache<T> cache;

    /** The cache key. */
    private @Nullable String cacheKey;

    /** The cache mode. */
    private @Nullable CacheMode cacheMode;

    /** Gives the expiration time. */
    private @Nullable Function<T, @Nullable Instant> expirationTime;

    /** Gives the start of the lifetime. */
    private @Nullable Function<T, @Nullable Instant> issueTime;

    /** The refresh period. */
    private @Nullable Duration refreshPeriod;

    /** Tells whether a cached value can be used. */
    private @Nullable Predicate<T> usable;

    /** Told when a value is replaced. */
    private @Nullable BiConsumer<T, T> replaced;

    /**
     * Constructor.
     *
     * @param label what the request is for
     * @param uri the URL that is called
     * @param fetch fetches the value
     */
    private Builder(final @NonNull RequestLabel label, final @NonNull URI uri, final @NonNull Fetch<T> fetch) {
      this.label = label;
      this.uri = uri;
      this.fetch = fetch;
    }

    /**
     * Sets the cache for the type of value. Without it, the value is not cached.
     *
     * @param cache the cache, or {@code null}
     * @return the builder
     */
    public @NonNull Builder<T> cache(final @Nullable FetchCache<T> cache) {
      this.cache = cache;
      return this;
    }

    /**
     * Sets the cache key. The default is the URL.
     *
     * @param cacheKey the cache key
     * @return the builder
     */
    public @NonNull Builder<T> cacheKey(final @NonNull String cacheKey) {
      this.cacheKey = Objects.requireNonNull(cacheKey, "cacheKey must not be null");
      return this;
    }

    /**
     * Sets the cache mode. The default is the mode of the cache settings.
     *
     * @param cacheMode the cache mode, or {@code null} for the default
     * @return the builder
     */
    public @NonNull Builder<T> cacheMode(final @Nullable CacheMode cacheMode) {
      this.cacheMode = cacheMode;
      return this;
    }

    /**
     * Sets the function that gives the expiration time of a fetched value. The default is that values never expire.
     *
     * @param expirationTime the function, which gives {@code null} for a value that does not expire
     * @return the builder
     */
    public @NonNull Builder<T> expirationTime(final @NonNull Function<T, @Nullable Instant> expirationTime) {
      this.expirationTime = Objects.requireNonNull(expirationTime, "expirationTime must not be null");
      return this;
    }

    /**
     * Sets the function that gives the start of the lifetime of a value, used to decide when it is refreshed. The
     * default is the time of the fetch.
     *
     * @param issueTime the function, which gives {@code null} for the time of the fetch
     * @return the builder
     */
    public @NonNull Builder<T> issueTime(final @NonNull Function<T, @Nullable Instant> issueTime) {
      this.issueTime = Objects.requireNonNull(issueTime, "issueTime must not be null");
      return this;
    }

    /**
     * Sets how long after a fetch a value that does not expire is refreshed. The default is never.
     *
     * @param refreshPeriod the refresh period
     * @return the builder
     */
    public @NonNull Builder<T> refreshPeriod(final @NonNull Duration refreshPeriod) {
      this.refreshPeriod = Objects.requireNonNull(refreshPeriod, "refreshPeriod must not be null");
      return this;
    }

    /**
     * Sets the function that tells whether a cached value can be used for this fetch. The default accepts any value.
     *
     * @param usable the predicate
     * @return the builder
     */
    public @NonNull Builder<T> usable(final @NonNull Predicate<T> usable) {
      this.usable = Objects.requireNonNull(usable, "usable must not be null");
      return this;
    }

    /**
     * Sets the function that is told, with the cached value and the new value, when a fetched value replaces a cached
     * value.
     *
     * @param replaced the function
     * @return the builder
     */
    public @NonNull Builder<T> replaced(final @NonNull BiConsumer<T, T> replaced) {
      this.replaced = Objects.requireNonNull(replaced, "replaced must not be null");
      return this;
    }

    /**
     * Builds the request.
     *
     * @return the request
     */
    public @NonNull FetchRequest<T> build() {
      return new FetchRequest<>(this.label, this.uri, this.fetch, this.cache, this.cacheKey, this.cacheMode,
          this.expirationTime, this.issueTime, this.refreshPeriod, this.usable, this.replaced);
    }
  }

}
