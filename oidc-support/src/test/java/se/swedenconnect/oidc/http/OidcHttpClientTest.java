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

import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidc.cache.CacheEntry;
import se.swedenconnect.oidc.cache.CacheMode;
import se.swedenconnect.oidc.cache.CacheSettings;
import se.swedenconnect.oidc.cache.InMemoryCacheStore;
import se.swedenconnect.oidc.cache.MutableClock;
import se.swedenconnect.oidc.core.ClockSettings;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Objects;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link OidcHttpClient}.
 *
 * @author Martin Lindström
 */
class OidcHttpClientTest {

  private static final Instant NOW = Instant.parse("2026-11-19T12:00:00Z");

  private static final String OP = "https://op.example.com";

  private static final URI JWKS_URI = URI.create(OP + "/jwks.json");

  private static final URI DISCOVERY = URI.create(OP + "/.well-known/openid-configuration");

  private static final RequestLabel DISCOVERY_LABEL = new RequestLabel("discovery", OP);

  private final MutableClock clock = new MutableClock(NOW);

  private final ClockSettings clockSettings = ClockSettings.defaults().withClock(this.clock);

  private final InMemoryCacheStore store = new InMemoryCacheStore(this.clockSettings);

  private final StubTransport transport = new StubTransport();

  private final OidcHttpClient client = new OidcHttpClient(this.transport,
      new CacheSettings(this.store, null, null, Duration.ofHours(2), Duration.ofHours(3), null, null,
          this.clockSettings));

  @Test
  void jwksAreCachedForTheJwksTimeToLive() throws Exception {
    final ECKey key = new ECKeyGenerator(Curve.P_256).keyID("k1").generate();
    this.transport.respond(JWKS_URI, new HttpResult(200, "application/jwk-set+json",
        new JWKSet(key.toPublicJWK()).toString()));
    assertThat(this.client.jwks(JWKS_URI, OP).getKeyByKeyId("k1")).isEqualTo(key.toPublicJWK());
    assertThat(this.client.jwks(JWKS_URI, OP).getKeyByKeyId("k1")).isNotNull();
    assertThat(this.transport.requests).hasSize(1);
    assertThat(this.transport.labels.getFirst()).isEqualTo(new RequestLabel(OidcHttpClient.JWKS_URI, OP));
    final CacheEntry entry = Objects.requireNonNull(this.store.get(JWKS_URI.toString()));
    assertThat(entry.metadata().valueExpirationTime()).isEqualTo(NOW.plus(Duration.ofHours(2)));

    this.client.jwks(JWKS_URI, null, CacheMode.REFRESH);
    assertThat(this.transport.requests).hasSize(2);
    assertThat(this.transport.labels.getLast().peer()).isNull();
  }

  @Test
  void jwksWithPrivateKeyIsRejected() throws Exception {
    final ECKey key = new ECKeyGenerator(Curve.P_256).keyID("k1").generate();
    this.transport.respondJson(JWKS_URI, new JWKSet(key).toString(false));
    assertThatThrownBy(() -> this.client.jwks(JWKS_URI, OP))
        .isInstanceOfSatisfying(FetchException.class,
            e -> assertThat(e.getError().type()).isEqualTo(FetchError.Type.INVALID_RESPONSE));
  }

  @Test
  void jsonIsCachedForTheMetadataTimeToLive() throws Exception {
    this.transport.respondJson(DISCOVERY, "{\"issuer\":\"" + OP + "\"}");
    final Map<String, Object> document = this.client.json(DISCOVERY, DISCOVERY_LABEL);
    assertThat(document).containsEntry("issuer", OP);
    assertThatThrownBy(() -> document.put("x", "y")).isInstanceOf(UnsupportedOperationException.class);
    this.clock.advance(Duration.ofHours(1));
    this.client.json(DISCOVERY, DISCOVERY_LABEL);
    assertThat(this.transport.requests).hasSize(1);
    assertThat(Objects.requireNonNull(this.store.get(DISCOVERY.toString())).metadata().valueExpirationTime())
        .isEqualTo(NOW.plus(Duration.ofHours(3)));

    this.client.json(DISCOVERY, DISCOVERY_LABEL, CacheMode.NO_CACHE);
    assertThat(this.transport.requests).hasSize(2);

    this.transport.respondJson(DISCOVERY, "[]");
    assertThatThrownBy(() -> this.client.json(DISCOVERY, DISCOVERY_LABEL, CacheMode.REFRESH))
        .isInstanceOfSatisfying(FetchException.class,
            e -> assertThat(e.getError().type()).isEqualTo(FetchError.Type.INVALID_RESPONSE));
  }

  @Test
  void withoutCache() throws Exception {
    final OidcHttpClient noCache = new OidcHttpClient(new RequestExecutor(this.transport, null, null));
    this.transport.respondJson(DISCOVERY, "{}");
    noCache.json(DISCOVERY, DISCOVERY_LABEL);
    noCache.json(DISCOVERY, DISCOVERY_LABEL);
    assertThat(this.transport.requests).hasSize(2);
    assertThat(noCache.getRequestExecutor().getTransport()).isSameAs(this.transport);
  }

  // The http URL is the point of the test
  @SuppressWarnings("HttpUrlsUsage")
  @Test
  void onlyHttpsUrls() {
    for (final String url : new String[] { "http://op.example.com/jwks", "https:///jwks",
        "https://op.example.com/jwks#f" }) {
      assertThatThrownBy(() -> this.client.jwks(URI.create(url), OP)).isInstanceOf(IllegalArgumentException.class);
      assertThatThrownBy(() -> this.client.json(URI.create(url), DISCOVERY_LABEL))
          .isInstanceOf(IllegalArgumentException.class);
    }
    assertThat(this.transport.requests).isEmpty();
  }

}
