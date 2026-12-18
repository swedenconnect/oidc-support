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
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import se.swedenconnect.oidc.cache.CacheEntry;
import se.swedenconnect.oidc.cache.CacheMode;
import se.swedenconnect.oidc.cache.CacheSettings;
import se.swedenconnect.oidc.cache.FetchCache;
import se.swedenconnect.oidc.cache.InMemoryCacheStore;
import se.swedenconnect.oidc.cache.MutableClock;
import se.swedenconnect.oidc.core.ClockSettings;

import java.io.IOException;
import java.net.ConnectException;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.http.HttpConnectTimeoutException;
import java.net.http.HttpTimeoutException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.function.BiConsumer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link RequestExecutor}, with a stub transport and a clock that is moved forward.
 *
 * @author Martin Lindström
 */
class RequestExecutorTest {

  private static final Instant NOW = Instant.parse("2026-11-19T12:00:00Z");

  private static final URI URL = URI.create("https://peer.example.com/document");

  private static final RequestLabel LABEL = new RequestLabel("document", "https://peer.example.com");

  private final MutableClock clock = new MutableClock(NOW);

  private final ClockSettings clockSettings = ClockSettings.defaults().withClock(this.clock);

  private final InMemoryCacheStore store = new InMemoryCacheStore(this.clockSettings);

  private final FetchCache<Map<String, Object>> cache = FetchCache.jsonObjects(this.store, this.clockSettings);

  private final StubTransport transport = new StubTransport();

  private final List<String> events = new ArrayList<>();

  private final RequestExecutor executor = new RequestExecutor(this.transport,
      CacheSettings.of(this.store, this.clockSettings), new RecordingListener(this.events));

  @Test
  void noCachingWithoutStore() throws Exception {
    final RequestExecutor noCache = new RequestExecutor(this.transport, null, null);
    this.transport.respondJson(URL, document(NOW));
    noCache.fetch(this.request(null, null));
    noCache.fetch(this.request(CacheMode.USE_CACHE, null));
    assertThat(this.calls()).isEqualTo(2);
    assertThat(noCache.getCacheSettings().mode()).isEqualTo(CacheMode.NO_CACHE);
    assertThat(noCache.getTransport()).isSameAs(this.transport);
  }

  @Test
  void useCache() throws Exception {
    this.transport.respondJson(URL, document(NOW));
    assertThat(iat(this.executor.fetch(this.request(null, null)))).isEqualTo(NOW);
    this.clock.advance(Duration.ofMinutes(10));
    this.executor.fetch(this.request(null, null));
    assertThat(this.calls()).isEqualTo(1);

    this.executor.fetch(this.request(CacheMode.NO_CACHE, null));
    assertThat(this.calls()).isEqualTo(2);
    assertThat(this.events).containsExactly("call document of https://peer.example.com null",
        "call document of https://peer.example.com null");
  }

  @Test
  void refreshAfterHalfTheLifetimeFromIssueTime() throws Exception {
    // Issued 20 minutes before the fetch and valid 1 hour, so refreshed 30 minutes after iat
    this.transport.respondJson(URL, document(NOW.minusSeconds(1200)));
    this.executor.fetch(this.request(null, null));

    this.clock.advance(Duration.ofSeconds(599));
    this.executor.fetch(this.request(null, null));
    assertThat(this.calls()).isEqualTo(1);

    this.transport.respondJson(URL, document(NOW.plusSeconds(600)));
    this.clock.advance(Duration.ofSeconds(1));
    assertThat(iat(this.executor.fetch(this.request(null, null)))).isEqualTo(NOW.plusSeconds(600));
    assertThat(this.calls()).isEqualTo(2);
  }

  @Test
  void lateFetchedValueIsNotRefreshedBeforeRetryDelay() throws Exception {
    // Issued 50 minutes before the fetch, so the refresh time has already passed
    this.transport.respondJson(URL, document(NOW.minusSeconds(3000)));
    this.executor.fetch(this.request(null, null));
    this.clock.advance(Duration.ofSeconds(59));
    this.executor.fetch(this.request(null, null));
    assertThat(this.calls()).isEqualTo(1);
    this.clock.advance(Duration.ofSeconds(1));
    this.executor.fetch(this.request(null, null));
    assertThat(this.calls()).isEqualTo(2);
  }

  @Test
  void valueWithoutExpirationIsRefreshedAfterRefreshPeriod() throws Exception {
    this.transport.respondJson(URL, "{}");
    final FetchRequest<Map<String, Object>> request = FetchRequest.builder(LABEL, URL, this.fetch())
        .cache(this.cache)
        .refreshPeriod(Duration.ofHours(1))
        .build();
    this.executor.fetch(request);
    this.clock.advance(Duration.ofMinutes(59));
    this.executor.fetch(request);
    assertThat(this.calls()).isEqualTo(1);
    this.clock.advance(Duration.ofMinutes(1));
    this.executor.fetch(request);
    assertThat(this.calls()).isEqualTo(2);

    final FetchRequest<Map<String, Object>> never = FetchRequest.builder(LABEL, URL, this.fetch())
        .cache(this.cache)
        .build();
    this.clock.advance(Duration.ofDays(365));
    this.executor.fetch(never);
    assertThat(this.calls()).isEqualTo(2);
  }

  @Test
  void failedRefreshUsesCachedValueAndWaitsForRetry() throws Exception {
    this.transport.respondJson(URL, document(NOW));
    final Map<String, Object> first = this.executor.fetch(this.request(null, null));

    this.clock.advance(Duration.ofMinutes(30));
    this.transport.respond(URL, new ConnectException("Connection refused"));
    assertThat(this.executor.fetch(this.request(null, null))).isEqualTo(first);
    assertThat(this.calls()).isEqualTo(2);
    final CacheEntry entry = Objects.requireNonNull(this.store.get(URL.toString()));
    assertThat(FetchCache.parseJsonObject(Objects.requireNonNull(entry.value()))).isEqualTo(first);
    assertThat(Objects.requireNonNull(entry.metadata().lastError()).error().type())
        .isEqualTo(FetchError.Type.CONNECTION_ERROR);
    assertThat(this.events).last().isEqualTo("stale document of https://peer.example.com CONNECTION_ERROR " + NOW);

    this.clock.advance(Duration.ofSeconds(59));
    assertThat(this.executor.fetch(this.request(null, null))).isEqualTo(first);
    assertThat(this.calls()).isEqualTo(2);

    this.clock.advance(Duration.ofSeconds(1));
    assertThat(this.executor.fetch(this.request(null, null))).isEqualTo(first);
    assertThat(this.calls()).isEqualTo(3);
  }

  @Test
  void failedFetchWithoutValueIsNotRepeatedBeforeRetry() throws Exception {
    this.transport.respond(URL, new ConnectException("Connection refused"));
    this.assertError(() -> this.executor.fetch(this.request(null, null)), FetchError.Type.CONNECTION_ERROR);
    this.clock.advance(Duration.ofSeconds(30));
    this.assertError(() -> this.executor.fetch(this.request(null, null)), FetchError.Type.CONNECTION_ERROR);
    assertThat(this.calls()).isEqualTo(1);

    this.clock.advance(Duration.ofSeconds(30));
    this.transport.respondJson(URL, document(this.clock.instant()));
    assertThat(this.executor.fetch(this.request(null, null))).isNotNull();
    assertThat(this.calls()).isEqualTo(2);
  }

  @Test
  void expiredValueIsNotUsed() throws Exception {
    this.transport.respondJson(URL, document(NOW));
    this.executor.fetch(this.request(null, null));
    this.clock.advance(Duration.ofHours(1));
    this.transport.respond(URL, new ConnectException("Connection refused"));
    this.assertError(() -> this.executor.fetch(this.request(null, null)), FetchError.Type.CONNECTION_ERROR);
    this.assertError(() -> this.executor.fetch(this.request(CacheMode.REFRESH_WITH_FALLBACK, null)),
        FetchError.Type.CONNECTION_ERROR);
  }

  @Test
  void refresh() throws Exception {
    this.transport.respondJson(URL, document(NOW));
    final Map<String, Object> first = this.executor.fetch(this.request(null, null));
    this.executor.fetch(this.request(CacheMode.REFRESH, null));
    assertThat(this.calls()).isEqualTo(2);

    this.transport.respond(URL, new ConnectException("Connection refused"));
    this.assertError(() -> this.executor.fetch(this.request(CacheMode.REFRESH, null)),
        FetchError.Type.CONNECTION_ERROR);
    assertThat(this.executor.fetch(this.request(null, null))).isEqualTo(first);
    assertThat(this.calls()).isEqualTo(3);
  }

  @Test
  void refreshWithFallback() throws Exception {
    this.transport.respond(URL, new ConnectException("Connection refused"));
    this.assertError(() -> this.executor.fetch(this.request(CacheMode.REFRESH_WITH_FALLBACK, null)),
        FetchError.Type.CONNECTION_ERROR);

    this.transport.respondJson(URL, document(NOW));
    final Map<String, Object> first = this.executor.fetch(this.request(CacheMode.REFRESH_WITH_FALLBACK, null));
    this.transport.respond(URL, new ConnectException("Connection refused"));
    assertThat(this.executor.fetch(this.request(CacheMode.REFRESH_WITH_FALLBACK, null))).isEqualTo(first);
    assertThat(this.calls()).isEqualTo(3);
    assertThat(Objects.requireNonNull(this.store.get(URL.toString())).metadata().lastError()).isNotNull();
  }

  @Test
  void cachedValueThatIsNotUsableIsNotUsed() throws Exception {
    this.transport.respondJson(URL, document(NOW));
    this.executor.fetch(this.request(null, null));
    final FetchRequest<Map<String, Object>> request = FetchRequest.builder(LABEL, URL, this.fetch())
        .cache(this.cache)
        .expirationTime(RequestExecutorTest::exp)
        .usable(value -> false)
        .build();
    this.executor.fetch(request);
    assertThat(this.calls()).isEqualTo(2);
  }

  @Test
  void replacedIsToldWhenValueIsReplaced() throws Exception {
    final List<String> replaced = new ArrayList<>();
    this.transport.respondJson(URL, document(NOW));
    this.executor.fetch(this.request(null, (old, value) -> replaced.add(iat(old) + " " + iat(value))));
    assertThat(replaced).isEmpty();
    this.transport.respondJson(URL, document(NOW.plusSeconds(1)));
    this.executor.fetch(this.request(CacheMode.REFRESH, (old, value) -> replaced.add(iat(old) + " " + iat(value))));
    assertThat(replaced).containsExactly(NOW + " " + NOW.plusSeconds(1));
  }

  @Test
  void simultaneousRequestsShareOneFetch() throws Exception {
    final CountDownLatch started = new CountDownLatch(1);
    final CountDownLatch release = new CountDownLatch(1);
    final String document = document(NOW);
    final List<URI> calls = new ArrayList<>();
    final HttpTransport blocking = new HttpTransport() {
      @Override
      public @NonNull HttpResult get(final @NonNull URI uri, final @NonNull RequestLabel label) {
        synchronized (calls) {
          calls.add(uri);
        }
        started.countDown();
        try {
          assertThat(release.await(5, TimeUnit.SECONDS)).isTrue();
        }
        catch (final InterruptedException e) {
          Thread.currentThread().interrupt();
        }
        return new HttpResult(200, "application/json", document);
      }

      @Override
      public @NonNull HttpResult postForm(final @NonNull URI uri, final @NonNull String encodedForm,
          final @NonNull Map<String, String> headers, final @NonNull RequestLabel label) {
        throw new UnsupportedOperationException();
      }
    };
    final RequestExecutor shared =
        new RequestExecutor(blocking, CacheSettings.of(this.store, this.clockSettings), null);
    final FetchRequest<Map<String, Object>> request = FetchRequest.builder(LABEL, URL,
            () -> RequestExecutor.parse(URL, shared.get(URL, LABEL), FetchCache::parseJsonObject))
        .cache(this.cache)
        .expirationTime(RequestExecutorTest::exp)
        .build();
    final FetchRequest<Map<String, Object>> refresh = FetchRequest.builder(LABEL, URL,
            () -> RequestExecutor.parse(URL, shared.get(URL, LABEL), FetchCache::parseJsonObject))
        .cache(this.cache)
        .cacheMode(CacheMode.REFRESH)
        .expirationTime(RequestExecutorTest::exp)
        .build();
    try (final ExecutorService executor = Executors.newFixedThreadPool(5)) {
      final List<Future<Map<String, Object>>> results = new ArrayList<>();
      results.add(executor.submit(() -> shared.fetch(request)));
      assertThat(started.await(5, TimeUnit.SECONDS)).isTrue();
      for (int i = 0; i < 4; i++) {
        results.add(executor.submit(() -> shared.fetch(refresh)));
      }
      Thread.sleep(200);
      release.countDown();
      for (final Future<Map<String, Object>> result : results) {
        assertThat(result.get(5, TimeUnit.SECONDS)).isNotNull();
      }
    }
    assertThat(calls).hasSize(1);
  }

  @Test
  void errorResponse() {
    this.transport.respond(URL, new HttpResult(404, "application/json",
        "{\"error\":\"not_found\",\"error_description\":\"Unknown document\"}"));
    final FetchError error = this.assertError(() -> this.executor.get(URL, LABEL), FetchError.Type.HTTP_STATUS);
    assertThat(error.httpStatus()).isEqualTo(404);
    assertThat(error.errorCode()).isEqualTo("not_found");
    assertThat(error.message()).isEqualTo("not_found from %s: Unknown document".formatted(URL));

    this.transport.respond(URL, new HttpResult(400, "application/json", "{\"error\":\"invalid_request\"}"));
    assertThat(this.assertError(() -> this.executor.get(URL, LABEL), FetchError.Type.HTTP_STATUS).message())
        .isEqualTo("invalid_request from %s".formatted(URL));

    this.transport.respond(URL, new HttpResult(503, "text/html", "<html></html>"));
    final FetchError noCode = this.assertError(() -> this.executor.get(URL, LABEL), FetchError.Type.HTTP_STATUS);
    assertThat(noCode.message()).isEqualTo("HTTP status 503 from %s".formatted(URL));
    assertThat(noCode.errorCode()).isNull();

    this.transport.respond(URL, new HttpResult(302, null, null));
    assertThat(this.assertError(() -> this.executor.get(URL, LABEL), FetchError.Type.HTTP_STATUS).httpStatus())
        .isEqualTo(302);
  }

  @Test
  void invalidResponses() {
    this.transport.respond(URL, new HttpResult(200, "application/json", null));
    this.assertError(() -> this.executor.get(URL, LABEL), FetchError.Type.INVALID_RESPONSE);
    this.transport.respond(URL, new HttpResult(200, "application/json", "  "));
    this.assertError(() -> this.executor.get(URL, LABEL), FetchError.Type.INVALID_RESPONSE);
    this.transport.respondJson(URL, "not json");
    this.assertError(() -> this.executor.fetch(this.request(null, null)), FetchError.Type.INVALID_RESPONSE);
  }

  @Test
  void wrongOrMissingContentTypeIsAccepted() throws Exception {
    this.transport.respond(URL, new HttpResult(200, "text/plain", "{}"));
    assertThat(this.executor.get(URL, LABEL, "application/json")).isEqualTo("{}");
    this.transport.respond(URL, new HttpResult(200, null, "{}"));
    assertThat(this.executor.get(URL, LABEL, "application/json")).isEqualTo("{}");
    this.transport.respond(URL, new HttpResult(200, "Application/JSON; charset=UTF-8", "{}"));
    assertThat(this.executor.get(URL, LABEL, "application/json")).isEqualTo("{}");
  }

  @Test
  void postForm() throws Exception {
    this.transport.respondJson(URL, "{}");
    assertThat(this.executor.postForm(URL, "a=b", Map.of("Authorization", "Basic x"), LABEL)).isEqualTo("{}");
    assertThat(this.transport.requests).containsExactly("POST " + URL);
  }

  @Test
  void ioErrors() {
    this.transport.respond(URL, new ConnectException("Connection refused"));
    this.assertError(() -> this.executor.get(URL, LABEL), FetchError.Type.CONNECTION_ERROR);
    this.transport.respond(URL, new HttpTimeoutException("request timed out"));
    this.assertError(() -> this.executor.get(URL, LABEL), FetchError.Type.TIMEOUT);
    this.transport.respond(URL, new HttpConnectTimeoutException("connect timed out"));
    this.assertError(() -> this.executor.get(URL, LABEL), FetchError.Type.TIMEOUT);
    this.transport.respond(URL, new IOException("wrapped", new SocketTimeoutException("Read timed out")));
    this.assertError(() -> this.executor.get(URL, LABEL), FetchError.Type.TIMEOUT);
  }

  @Test
  void authenticationRequiredIsNotReportedAsCall() {
    final FetchRequest<Map<String, Object>> request = FetchRequest.<Map<String, Object>>builder(LABEL, URL, () -> {
      throw new FetchException(FetchError.authenticationRequired("no credentials"));
    }).build();
    this.assertError(() -> this.executor.fetch(request), FetchError.Type.AUTHENTICATION_REQUIRED);
    assertThat(this.events).isEmpty();
  }

  @Test
  void failingListenerDoesNotStopTheFetch() throws Exception {
    final RequestExecutor failing = new RequestExecutor(this.transport, null, new FetchListener() {
      @Override
      public void onCall(final @NonNull RequestLabel label, final @NonNull URI uri, final @Nullable FetchError error,
          final @NonNull Duration duration) {
        throw new IllegalStateException("listener failed");
      }
    });
    this.transport.respondJson(URL, "{}");
    assertThat(failing.fetch(this.request(null, null))).isEmpty();
  }

  private FetchRequest<Map<String, Object>> request(final @Nullable CacheMode mode,
      final @Nullable BiConsumer<Map<String, Object>, Map<String, Object>> replaced) {
    return new FetchRequest<>(LABEL, URL, this.fetch(), this.cache, null, mode, RequestExecutorTest::exp,
        RequestExecutorTest::iat, null, null, replaced);
  }

  private FetchRequest.Fetch<Map<String, Object>> fetch() {
    return () -> RequestExecutor.parse(URL, this.executor.get(URL, LABEL, "application/json"),
        FetchCache::parseJsonObject);
  }

  private long calls() {
    return this.transport.requests.stream().filter(r -> r.endsWith(URL.toString())).count();
  }

  private FetchError assertError(final Executable call, final FetchError.Type type) {
    final FetchError[] error = new FetchError[1];
    assertThatThrownBy(call::execute).isInstanceOfSatisfying(FetchException.class, e -> {
      assertThat(e.getError().type()).isEqualTo(type);
      error[0] = e.getError();
    });
    return error[0];
  }

  private static @Nullable Instant iat(final Map<String, Object> value) {
    return value.get("iat") instanceof final Number iat ? Instant.ofEpochSecond(iat.longValue()) : null;
  }

  private static @Nullable Instant exp(final Map<String, Object> value) {
    return value.get("exp") instanceof final Number exp ? Instant.ofEpochSecond(exp.longValue()) : null;
  }

  /**
   * A document issued at the given time and valid for one hour.
   */
  private static String document(final Instant iat) {
    return "{\"iat\":%d,\"exp\":%d}".formatted(iat.getEpochSecond(), iat.plusSeconds(3600).getEpochSecond());
  }

  /**
   * A listener that records what it is told.
   */
  private record RecordingListener(List<String> events) implements FetchListener {

    @Override
    public void onCall(final @NonNull RequestLabel label, final @NonNull URI uri, final @Nullable FetchError error,
        final @NonNull Duration duration) {
      this.events.add("call " + label + " " + (error != null ? error.type() : null));
    }

    @Override
    public void onStaleValueUsed(final @NonNull RequestLabel label, final @NonNull URI uri,
        final @NonNull FetchError error, final @Nullable Instant lastFetched) {
      this.events.add("stale " + label + " " + error.type() + " " + lastFetched);
    }
  }

}
