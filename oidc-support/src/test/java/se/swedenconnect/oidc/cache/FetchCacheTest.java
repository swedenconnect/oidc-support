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

import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidc.core.ClockSettings;
import se.swedenconnect.oidc.http.FetchError;

import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link FetchCache}.
 *
 * @author Martin Lindström
 */
class FetchCacheTest {

  private static final Instant NOW = Instant.parse("2026-11-19T12:00:00Z");

  private static final String KEY = "https://op.example.com/.well-known/openid-configuration";

  private final MutableClock clock = new MutableClock(NOW);

  private final ClockSettings clockSettings = ClockSettings.defaults().withClock(this.clock);

  private final InMemoryCacheStore store = new InMemoryCacheStore(this.clockSettings);

  private final FetchCache<Map<String, Object>> documents = FetchCache.jsonObjects(this.store, this.clockSettings);

  @Test
  void jsonObject() throws Exception {
    final Map<String, Object> document = this.createDocument();
    this.documents.put(KEY, document, NOW.plusSeconds(3600));

    final CachedValue<Map<String, Object>> cached = this.documents.get(KEY);
    assertThat(cached).isNotNull();
    assertThat(cached.value()).isEqualTo(document);
    assertThat(cached.metadata()).isEqualTo(CacheEntryMetadata.fetched(NOW.plusSeconds(3600), NOW));
    assertThat(this.stored().value()).isEqualTo("{\"issuer\":\"https://op.example.com\"}");
  }

  @Test
  void jsonObjectCannotBeModified() throws Exception {
    final Map<String, Object> parsed = FetchCache.parseJsonObject("{\"a\":1}");
    //noinspection DataFlowIssue
    assertThatThrownBy(() -> parsed.put("b", 2)).isInstanceOf(UnsupportedOperationException.class);
    assertThatThrownBy(() -> FetchCache.parseJsonObject("[1]")).isInstanceOf(ParseException.class);
    assertThatThrownBy(() -> FetchCache.parseJsonObject("[]")).isInstanceOf(ParseException.class);
  }

  @Test
  void jwkSet() throws Exception {
    final ECKey key = new ECKeyGenerator(Curve.P_256).keyID("k1").generate();
    final JWKSet jwks = new JWKSet(key.toPublicJWK());
    final FetchCache<JWKSet> cache = FetchCache.jwkSets(this.store, this.clockSettings);
    cache.put("https://op.example.com/jwks", jwks, NOW.plusSeconds(60));
    final CachedValue<JWKSet> cached = cache.get("https://op.example.com/jwks");
    assertThat(cached).isNotNull();
    assertThat(Objects.requireNonNull(cached.value()).getKeyByKeyId("k1")).isEqualTo(key.toPublicJWK());
  }

  @Test
  void jwkSetWithPrivateKeyIsRejected() throws Exception {
    final ECKey key = new ECKeyGenerator(Curve.P_256).keyID("k1").generate();
    assertThatThrownBy(() -> FetchCache.parsePublicJwkSet(new JWKSet(key).toString(false)))
        .isInstanceOf(ParseException.class)
        .hasMessageContaining("k1");
    assertThatThrownBy(() -> FetchCache.parsePublicJwkSet("{}")).isInstanceOf(ParseException.class);
  }

  @Test
  void valueThatCannotBeParsedIsMissingButKept() {
    final FetchCache<JWKSet> jwkSets = FetchCache.jwkSets(this.store, this.clockSettings);
    for (final String value : List.of("[]", "not json")) {
      this.store.put(KEY, new CacheEntry(value, CacheEntryMetadata.fetched(NOW.plusSeconds(60), NOW)));
      assertThat(this.documents.get(KEY)).isNull();
      assertThat(jwkSets.get(KEY)).isNull();
      assertThat(this.store.get(KEY)).isNotNull();
    }

    this.documents.recordError(KEY, FetchError.timeout("Timed out"), Duration.ofSeconds(30));
    final CachedValue<Map<String, Object>> cached = this.documents.get(KEY);
    assertThat(cached).isNotNull();
    assertThat(cached.value()).isNull();
    assertThat(cached.metadata().isWaitingToRetry(NOW)).isTrue();
  }

  @Test
  void parsedValueIsReused() throws Exception {
    final Map<String, Object> ec = this.createDocument();
    this.documents.put(KEY, ec, NOW.plusSeconds(60));
    assertThat(this.cached(this.documents).value()).isSameAs(ec);

    final CacheEntry stored = this.stored();
    this.store.put(KEY, new CacheEntry(stored.value(), stored.metadata()));
    final Map<String, Object> parsed = this.cached(this.documents).value();
    assertThat(parsed).isNotSameAs(ec);
    assertThat(this.cached(this.documents).value()).isSameAs(parsed);
  }

  @Test
  void expiredValueIsNotReturned() throws Exception {
    final Map<String, Object> ec = this.createDocument();
    this.documents.put(KEY, ec, NOW.plusSeconds(60));
    this.clock.advance(Duration.ofSeconds(59));
    assertThat(this.documents.get(KEY)).isNotNull();
    this.clock.advance(Duration.ofSeconds(1));
    assertThat(this.documents.get(KEY)).isNull();
  }

  @Test
  void expiredValueIsNotReturnedFromStoreThatKeepsIt() throws Exception {
    final CacheStore keepingStore = new CacheStore() {
      private @Nullable CacheEntry entry;

      @Override
      public @Nullable CacheEntry get(final @NonNull String key) {
        return this.entry;
      }

      @Override
      public void put(final @NonNull String key, final @NonNull CacheEntry entry) {
        this.entry = entry;
      }

      @Override
      public void remove(final @NonNull String key) {
        this.entry = null;
      }
    };
    final FetchCache<Map<String, Object>> cache =
        FetchCache.jsonObjects(keepingStore, this.clockSettings);
    cache.put(KEY, this.createDocument(), NOW.plusSeconds(60));
    this.clock.advance(Duration.ofSeconds(60));
    assertThat(cache.get(KEY)).isNull();
    assertThat(keepingStore.get(KEY)).isNull();
  }

  @Test
  void expiredValueIsNotStored() throws Exception {
    final Map<String, Object> ec = this.createDocument();
    this.documents.put(KEY, ec, NOW.plusSeconds(60));
    this.documents.put(KEY, ec, NOW);
    assertThat(this.store.get(KEY)).isNull();
    this.documents.put(KEY, ec, NOW.minusSeconds(1));
    assertThat(this.store.get(KEY)).isNull();
  }

  @Test
  void recordErrorWithValidValue() throws Exception {
    final Map<String, Object> ec = this.createDocument();
    this.documents.put(KEY, ec, NOW.plusSeconds(3600));
    this.clock.advance(Duration.ofSeconds(10));
    final FetchError error = FetchError.httpStatus(503, "Unavailable");
    this.documents.recordError(KEY, error, Duration.ofSeconds(30));

    final CachedValue<Map<String, Object>> cached = this.documents.get(KEY);
    assertThat(cached).isNotNull();
    assertThat(cached.value()).isSameAs(ec);
    assertThat(cached.metadata()).isEqualTo(new CacheEntryMetadata(NOW.plusSeconds(3600), NOW,
        new CacheEntryMetadata.LastError(error, NOW.plusSeconds(10), NOW.plusSeconds(40))));
    assertThat(cached.metadata().isWaitingToRetry(this.clock.instant())).isTrue();

    this.clock.advance(Duration.ofSeconds(30));
    assertThat(this.cached(this.documents).metadata().isWaitingToRetry(this.clock.instant()))
        .isFalse();

    this.documents.put(KEY, ec, NOW.plusSeconds(3600));
    assertThat(this.cached(this.documents).metadata())
        .isEqualTo(CacheEntryMetadata.fetched(NOW.plusSeconds(3600), NOW.plusSeconds(40)));
  }

  @Test
  void recordErrorWithoutValue() {
    final FetchError error = FetchError.connectionError("Connection refused");
    this.documents.recordError(KEY, error, Duration.ofSeconds(30));

    final CachedValue<Map<String, Object>> cached = this.documents.get(KEY);
    assertThat(cached).isNotNull();
    assertThat(cached.value()).isNull();
    assertThat(cached.metadata()).isEqualTo(
        CacheEntryMetadata.failed(new CacheEntryMetadata.LastError(error, NOW, NOW.plusSeconds(30))));

    this.clock.advance(Duration.ofSeconds(30));
    assertThat(this.documents.get(KEY)).isNull();
    assertThat(this.store.get(KEY)).isNull();
  }

  @Test
  void recordErrorAfterValueHasExpired() throws Exception {
    this.documents.put(KEY, this.createDocument(), NOW.plusSeconds(60));
    final FetchError error = FetchError.timeout("Timed out");
    this.clock.advance(Duration.ofSeconds(50));
    this.documents.recordError(KEY, error, Duration.ofSeconds(30));
    this.clock.advance(Duration.ofSeconds(10));
    final CachedValue<Map<String, Object>> cached = this.documents.get(KEY);
    assertThat(cached).isNotNull();
    assertThat(cached.value()).isNull();

    this.documents.recordError(KEY, error, Duration.ofSeconds(30));
    assertThat(this.stored().value()).isNull();
  }

  @Test
  void retryDelayMustBePositive() {
    assertThatThrownBy(() -> this.documents.recordError(KEY, FetchError.timeout("t"), Duration.ZERO))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void remove() throws Exception {
    this.documents.put(KEY, this.createDocument(), NOW.plusSeconds(60));
    this.documents.remove(KEY);
    assertThat(this.documents.get(KEY)).isNull();
  }

  private <T> CachedValue<T> cached(final FetchCache<T> cache) {
    final CachedValue<T> cached = cache.get(KEY);
    assertThat(cached).isNotNull();
    return Objects.requireNonNull(cached);
  }

  private CacheEntry stored() {
    final CacheEntry entry = this.store.get(KEY);
    assertThat(entry).isNotNull();
    return Objects.requireNonNull(entry);
  }

  private Map<String, Object> createDocument() throws Exception {
    return FetchCache.parseJsonObject("{\"issuer\":\"https://op.example.com\"}");
  }

}
