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

import com.nimbusds.jose.util.JSONObjectUtils;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.swedenconnect.oidc.cache.CacheEntryMetadata;
import se.swedenconnect.oidc.cache.CacheMode;
import se.swedenconnect.oidc.cache.CacheSettings;
import se.swedenconnect.oidc.cache.CachedValue;
import se.swedenconnect.oidc.cache.FetchCache;

import java.io.IOException;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.http.HttpTimeoutException;
import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.ExecutionException;

/**
 * Sends requests to peers through an {@link HttpTransport}, with a cache.
 * <p>
 * {@link #get(URI, RequestLabel, String...)} and {@link #postForm(URI, String, Map, RequestLabel, String...)} send a
 * request and check the response. The status must be 200 and the body must not be empty. A response with another
 * content type than expected is accepted and logged. {@link #fetch(FetchRequest)} makes a fetch and caches its value
 * as the {@link CacheMode} says. Simultaneous fetches of the same value share one request.
 * </p>
 * <p>
 * Requests are logged at DEBUG, and in full at TRACE, the request before it is sent and the response when it arrives.
 * The {@link FetchListener} is told about every request that {@link #fetch(FetchRequest)} sends, and about cached
 * values used after a failed fetch.
 * </p>
 *
 * @author Martin Lindström
 */
public class RequestExecutor {

  /** The logger. */
  private static final Logger log = LoggerFactory.getLogger(RequestExecutor.class);

  /** The transport. */
  private final HttpTransport transport;

  /** The cache settings. */
  private final CacheSettings cacheSettings;

  /** The listener. */
  private final FetchListener listener;

  /** The fetches in progress, by cache key. */
  private final ConcurrentMap<String, CompletableFuture<Object>> fetches = new ConcurrentHashMap<>();

  /**
   * Constructor.
   *
   * @param transport the transport
   * @param cacheSettings the cache settings, or {@code null} for {@link CacheSettings#none()}
   * @param listener the listener, or {@code null} for none
   */
  public RequestExecutor(final @NonNull HttpTransport transport, final @Nullable CacheSettings cacheSettings,
      final @Nullable FetchListener listener) {
    this.transport = Objects.requireNonNull(transport, "transport must not be null");
    this.cacheSettings = cacheSettings != null ? cacheSettings : CacheSettings.none();
    this.listener = listener != null ? listener : FetchListener.NONE;
  }

  /**
   * Gives the transport.
   *
   * @return the transport
   */
  public @NonNull HttpTransport getTransport() {
    return this.transport;
  }

  /**
   * Gives the cache settings.
   *
   * @return the cache settings
   */
  public @NonNull CacheSettings getCacheSettings() {
    return this.cacheSettings;
  }

  /**
   * Sends a GET request and gives the body of a successful response.
   *
   * @param uri the URL, with any query parameters
   * @param label what the request is for
   * @param contentTypes the content types that the specifications give for the response
   * @return the body
   * @throws FetchException if the request fails, the status is not 200, or the body is empty
   */
  public @NonNull String get(final @NonNull URI uri, final @NonNull RequestLabel label,
      final @NonNull String... contentTypes) throws FetchException {
    Objects.requireNonNull(uri, "uri must not be null");
    Objects.requireNonNull(label, "label must not be null");
    return this.call(uri, label, "GET", null, Map.of(), () -> this.transport.get(uri, label), contentTypes);
  }

  /**
   * Sends a POST request with a body of the type {@code application/x-www-form-urlencoded}, and gives the body of a
   * successful response.
   *
   * @param uri the URL
   * @param encodedForm the form parameters, encoded as {@code application/x-www-form-urlencoded}
   * @param headers the extra headers, which may be empty
   * @param label what the request is for
   * @param contentTypes the content types that the specifications give for the response
   * @return the body
   * @throws FetchException if the request fails, the status is not 200, or the body is empty
   */
  public @NonNull String postForm(final @NonNull URI uri, final @NonNull String encodedForm,
      final @NonNull Map<String, String> headers, final @NonNull RequestLabel label,
      final @NonNull String... contentTypes) throws FetchException {
    Objects.requireNonNull(uri, "uri must not be null");
    Objects.requireNonNull(encodedForm, "encodedForm must not be null");
    Objects.requireNonNull(headers, "headers must not be null");
    Objects.requireNonNull(label, "label must not be null");
    return this.call(uri, label, "POST", encodedForm, headers,
        () -> this.transport.postForm(uri, encodedForm, headers, label), contentTypes);
  }

  /**
   * Parses a response body.
   *
   * @param <T> the type of the result
   * @param uri where the body came from, for messages
   * @param body the body
   * @param parser the parser
   * @return the result
   * @throws FetchException with {@link FetchError.Type#INVALID_RESPONSE} if the body cannot be parsed
   */
  public static <T> @NonNull T parse(final @NonNull URI uri, final @NonNull String body,
      final FetchCache.@NonNull ValueParser<T> parser) throws FetchException {
    try {
      return parser.parse(body.strip());
    }
    catch (final ParseException e) {
      throw new FetchException(
          FetchError.invalidResponse("Invalid response from %s: %s".formatted(uri, e.getMessage())), e);
    }
  }

  /**
   * Gets a value according to the cache mode, see {@link CacheMode}. A value is cached only if the request has a
   * cache and the cache settings have a store.
   *
   * @param <T> the type of the value
   * @param request the request
   * @return the value
   * @throws FetchException if the value cannot be obtained
   */
  public <T> @NonNull T fetch(final @NonNull FetchRequest<T> request) throws FetchException {
    Objects.requireNonNull(request, "request must not be null");
    final FetchRequest.Fetch<T> observed = () -> this.observe(request);
    final String key = request.getCacheKey();
    final CacheMode mode = request.getCacheMode() != null ? request.getCacheMode() : this.cacheSettings.mode();
    final FetchCache<T> cache = request.getCache();
    if (mode == CacheMode.NO_CACHE || cache == null || this.cacheSettings.store() == null) {
      log.debug("Fetching {} ({}) without the cache", key, request.getLabel());
      return observed.fetch();
    }
    switch (mode) {
      case REFRESH -> {
        log.debug("Fetching {} ({}), replacing any cached value", key, request.getLabel());
        return this.fetchAndStore(request, cache, observed);
      }
      case REFRESH_WITH_FALLBACK -> {
        log.debug("Fetching {} ({}), with the cached value as fallback", key, request.getLabel());
        try {
          return this.fetchAndStore(request, cache, observed);
        }
        catch (final FetchException e) {
          final CachedValue<T> fallback = cache.get(key);
          final T value = usableValue(fallback, request);
          if (fallback == null || value == null) {
            throw e;
          }
          log.warn("Fetch of {} failed, using the cached value: {}", key, e.getError());
          this.staleValueUsed(request, e.getError(), fallback.metadata());
          return value;
        }
      }
      default -> {
        final Instant now = this.cacheSettings.clockSettings().now();
        final CachedValue<T> cached = cache.get(key);
        final T value = usableValue(cached, request);
        if (cached != null && value != null) {
          if (!this.isRefreshDue(request, value, cached.metadata(), now)
              || cached.metadata().isWaitingToRetry(now)) {
            log.debug("Using the cached value of {} ({})", key, request.getLabel());
            return value;
          }
          try {
            log.debug("Refreshing the cached value of {} ({})", key, request.getLabel());
            return this.fetchAndStore(request, cache, observed);
          }
          catch (final FetchException e) {
            log.warn("Refresh of {} failed, using the cached value: {}", key, e.getError());
            this.staleValueUsed(request, e.getError(), cached.metadata());
            return value;
          }
        }
        if (cached != null && cached.metadata().isWaitingToRetry(now)) {
          final CacheEntryMetadata.LastError lastError = Objects.requireNonNull(cached.metadata().lastError());
          log.debug("Not fetching {} before {}, the last fetch failed: {}", key, lastError.retryAfter(),
              lastError.error());
          throw new FetchException(lastError.error());
        }
        log.debug("No usable cached value of {} ({}), fetching it", key, request.getLabel());
        return this.fetchAndStore(request, cache, observed);
      }
    }
  }

  /**
   * Fetches a value and stores it, or records the error if the fetch fails. Simultaneous calls for the same key share
   * one fetch.
   *
   * @param <T> the type of the value
   * @param request the request
   * @param cache the cache
   * @param fetch fetches the value
   * @return the value
   * @throws FetchException if the fetch fails
   */
  @SuppressWarnings("unchecked")
  private <T> @NonNull T fetchAndStore(final @NonNull FetchRequest<T> request, final @NonNull FetchCache<T> cache,
      final FetchRequest.@NonNull Fetch<T> fetch) throws FetchException {
    final String key = request.getCacheKey();
    final CompletableFuture<Object> future = new CompletableFuture<>();
    final CompletableFuture<Object> ongoing = this.fetches.putIfAbsent(key, future);
    if (ongoing != null) {
      log.debug("Waiting for the ongoing fetch of {}", key);
      return (T) awaitFetch(key, ongoing);
    }
    try {
      final CachedValue<T> previous = request.getReplaced() != null ? cache.get(key) : null;
      final T value = fetch.fetch();
      final Instant expiration = request.getExpirationTime().apply(value);
      cache.put(key, value, expiration);
      log.debug("Stored {} in the cache, expires {}", key, expiration != null ? expiration : "never");
      future.complete(value);
      if (request.getReplaced() != null && previous != null && previous.value() != null) {
        request.getReplaced().accept(previous.value(), value);
      }
      return value;
    }
    catch (final FetchException e) {
      cache.recordError(key, e.getError(), this.cacheSettings.retryDelay());
      log.debug("Recorded the failed fetch of {} in the cache, not fetched again for {}: {}", key,
          this.cacheSettings.retryDelay(), e.getError());
      future.completeExceptionally(e);
      throw e;
    }
    catch (final RuntimeException e) {
      future.completeExceptionally(e);
      throw e;
    }
    finally {
      this.fetches.remove(key, future);
    }
  }

  /**
   * Makes the fetch of a request and tells the listener how it went.
   *
   * @param <T> the type of the value
   * @param request the request
   * @return the value
   * @throws FetchException if the fetch fails
   */
  private <T> @NonNull T observe(final @NonNull FetchRequest<T> request) throws FetchException {
    final long start = System.nanoTime();
    try {
      final T value = request.getFetch().fetch();
      this.called(request, null, start);
      return value;
    }
    catch (final FetchException e) {
      if (e.getError().type() != FetchError.Type.AUTHENTICATION_REQUIRED) {
        this.called(request, e.getError(), start);
      }
      throw e;
    }
  }

  /**
   * Tells the listener about a request.
   *
   * @param request the request
   * @param error what went wrong, or {@code null}
   * @param start the start of the request, from {@link System#nanoTime()}
   */
  private void called(final @NonNull FetchRequest<?> request, final @Nullable FetchError error, final long start) {
    try {
      this.listener.onCall(request.getLabel(), request.getUri(), error, Duration.ofNanos(System.nanoTime() - start));
    }
    catch (final RuntimeException e) {
      log.warn("The listener failed when told about the request to {}: {}", request.getUri(), e.getMessage(), e);
    }
  }

  /**
   * Tells the listener that a cached value was given after a failed fetch.
   *
   * @param request the request
   * @param error what went wrong
   * @param metadata the metadata of the cached value
   */
  private void staleValueUsed(final @NonNull FetchRequest<?> request, final @NonNull FetchError error,
      final @NonNull CacheEntryMetadata metadata) {
    try {
      this.listener.onStaleValueUsed(request.getLabel(), request.getUri(), error, metadata.lastFetched());
    }
    catch (final RuntimeException e) {
      log.warn("The listener failed when told about the cached value of {}: {}", request.getUri(), e.getMessage(), e);
    }
  }

  /**
   * Waits for a fetch made by another call.
   *
   * @param key the cache key, for messages
   * @param fetch the fetch
   * @return the value
   * @throws FetchException if the fetch failed, or the thread was interrupted
   */
  private static @NonNull Object awaitFetch(final @NonNull String key, final @NonNull CompletableFuture<Object> fetch)
      throws FetchException {
    try {
      return fetch.get();
    }
    catch (final ExecutionException e) {
      if (e.getCause() instanceof final FetchException fetchException) {
        throw new FetchException(fetchException.getError(), fetchException);
      }
      if (e.getCause() instanceof final RuntimeException runtimeException) {
        throw runtimeException;
      }
      throw new IllegalStateException(e.getCause());
    }
    catch (final InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new FetchException(FetchError.connectionError("Interrupted while waiting for the fetch of " + key), e);
    }
  }

  /**
   * Tells whether a cached value is due for refresh, see {@link CacheSettings}. The lifetime of a value that expires
   * runs from the start given by the request, or from the fetch, to its expiration time. A value that does not expire
   * is refreshed when the refresh period of the request has passed since the fetch, and never without one.
   *
   * @param <T> the type of the value
   * @param request the request
   * @param value the value
   * @param metadata the metadata of the cache entry
   * @param now the current time
   * @return whether the value should be fetched again
   */
  private <T> boolean isRefreshDue(final @NonNull FetchRequest<T> request, final @NonNull T value,
      final @NonNull CacheEntryMetadata metadata, final @NonNull Instant now) {
    final Instant lastFetched = Objects.requireNonNull(metadata.lastFetched());
    final Instant expirationTime = metadata.valueExpirationTime();
    final Instant refreshTime;
    if (expirationTime == null) {
      if (request.getRefreshPeriod() == null) {
        return false;
      }
      refreshTime = lastFetched.plus(request.getRefreshPeriod());
    }
    else {
      final Instant issueTime = request.getIssueTime().apply(value);
      final Instant start = issueTime != null && issueTime.isBefore(expirationTime) ? issueTime : lastFetched;
      final long lifetime = Math.max(0, Duration.between(start, expirationTime).toMillis());
      refreshTime = start.plusMillis((long) (lifetime * this.cacheSettings.refreshFactor()));
    }
    final Instant earliest = lastFetched.plus(this.cacheSettings.retryDelay());
    return !now.isBefore(refreshTime.isAfter(earliest) ? refreshTime : earliest);
  }

  /**
   * Gives the value of a cache entry if it can be used.
   *
   * @param <T> the type of the value
   * @param cached the cache entry, or {@code null}
   * @param request the request, which tells whether the value can be used
   * @return the value, or {@code null}
   */
  private static <T> @Nullable T usableValue(final @Nullable CachedValue<T> cached,
      final @NonNull FetchRequest<T> request) {
    return cached != null && cached.value() != null && request.getUsable().test(cached.value())
        ? cached.value()
        : null;
  }

  /**
   * Sends a request.
   */
  @FunctionalInterface
  private interface HttpCall {

    /**
     * Sends the request.
     *
     * @return the response
     * @throws IOException if the request fails
     */
    @NonNull HttpResult call() throws IOException;
  }

  /**
   * Sends a request and gives the body of a successful response. The request and the response are logged at DEBUG,
   * and in full at TRACE.
   *
   * @param uri the URL
   * @param label what the request is for
   * @param method the HTTP method, for the log
   * @param form the encoded form of a POST, or {@code null}, for the log
   * @param headers the extra headers of the request, for the log
   * @param call the call
   * @param contentTypes the content types that the specifications give for the response
   * @return the body
   * @throws FetchException if the request fails, the status is not 200, or the body is empty
   */
  private @NonNull String call(final @NonNull URI uri, final @NonNull RequestLabel label,
      final @NonNull String method, final @Nullable String form, final @NonNull Map<String, String> headers,
      final @NonNull HttpCall call, final @NonNull String... contentTypes) throws FetchException {
    log.debug("Sending {} request to {} ({})", method, uri, label);
    if (log.isTraceEnabled()) {
      log.trace("{} request to {}{}{}", method, uri,
          headers.isEmpty() ? "" : "\nHeaders: " + headers.keySet(),
          form != null ? "\nForm parameters:\n" + HttpTraceFormatter.formatForm(form) : "");
    }
    final long start = System.nanoTime();
    final HttpResult result;
    try {
      result = call.call();
    }
    catch (final IOException e) {
      final String message = "Request to %s failed: %s".formatted(uri, e.getMessage());
      log.debug("{} request to {} failed after {} ms: {}", method, uri, elapsedMillis(start), e.getMessage());
      throw new FetchException(isTimeout(e) ? FetchError.timeout(message) : FetchError.connectionError(message), e);
    }
    log.debug("Response from {} with status {} after {} ms", uri, result.status(), elapsedMillis(start));
    if (log.isTraceEnabled()) {
      log.trace("Response from {} with status {} and Content-Type {}:\n{}", uri, result.status(),
          result.contentType(), HttpTraceFormatter.formatBody(result.body()));
    }
    if (result.status() != 200) {
      throw new FetchException(httpStatusError(uri, result));
    }
    if (contentTypes.length > 0
        && Arrays.stream(contentTypes).noneMatch(contentType -> isMediaType(result.contentType(), contentType))) {
      log.info("Response from {} has Content-Type {} instead of {} and is accepted", uri, result.contentType(),
          String.join(" or ", contentTypes));
    }
    if (result.body() == null || result.body().isBlank()) {
      throw new FetchException(FetchError.invalidResponse("Empty response from %s".formatted(uri)));
    }
    return result.body();
  }

  /**
   * Gives the milliseconds since a start time.
   *
   * @param start the start, from {@link System#nanoTime()}
   * @return the milliseconds
   */
  private static long elapsedMillis(final long start) {
    return Duration.ofNanos(System.nanoTime() - start).toMillis();
  }

  /**
   * Creates the error for a response with an HTTP status that is not a success. If the body is a JSON error response,
   * with an {@code error} member, its {@code error} code is kept, and the message holds the code and the description.
   *
   * @param uri the URL that was called
   * @param result the result
   * @return the error
   */
  private static @NonNull FetchError httpStatusError(final @NonNull URI uri, final @NonNull HttpResult result) {
    if (result.body() != null) {
      try {
        final Map<String, Object> error = JSONObjectUtils.parse(result.body());
        if (error.get("error") instanceof final String code) {
          return FetchError.httpStatus(result.status(), code,
              error.get("error_description") instanceof final String description
                  ? "%s from %s: %s".formatted(code, uri, description)
                  : "%s from %s".formatted(code, uri));
        }
      }
      catch (final ParseException e) {
        // Not a JSON error response
      }
    }
    return FetchError.httpStatus(result.status(), "HTTP status %d from %s".formatted(result.status(), uri));
  }

  /**
   * Tells whether an exception, or one of its causes, is a timeout.
   *
   * @param e the exception
   * @return whether it is a timeout
   */
  private static boolean isTimeout(final @NonNull Throwable e) {
    for (Throwable t = e; t != null; t = t.getCause()) {
      if (t instanceof HttpTimeoutException || t instanceof SocketTimeoutException) {
        return true;
      }
    }
    return false;
  }

  /**
   * Tells whether a {@code Content-Type} header has the given media type.
   *
   * @param contentType the header, or {@code null}
   * @param mediaType the media type
   * @return whether the media type matches, ignoring case and parameters
   */
  private static boolean isMediaType(final @Nullable String contentType, final @NonNull String mediaType) {
    if (contentType == null) {
      return false;
    }
    final int separator = contentType.indexOf(';');
    return (separator >= 0 ? contentType.substring(0, separator) : contentType).strip().equalsIgnoreCase(mediaType);
  }

}
