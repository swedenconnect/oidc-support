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

import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidc.cache.CacheSettings;
import se.swedenconnect.oidc.cache.InMemoryCacheStore;
import se.swedenconnect.oidc.cache.MutableClock;
import se.swedenconnect.oidc.core.ClockSettings;
import se.swedenconnect.oidc.http.FetchError;
import se.swedenconnect.oidc.http.FetchException;
import se.swedenconnect.oidc.http.OidcHttpClient;
import se.swedenconnect.oidc.http.StubTransport;

import java.net.URI;
import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link JwksResolver} and {@link PeerJwks}.
 *
 * @author Martin Lindström
 */
class JwksResolverTest {

  private static final Instant NOW = Instant.parse("2026-11-19T12:00:00Z");

  private static final String OP = "https://op.example.com";

  private static final URI JWKS_URI = URI.create(OP + "/jwks.json");

  private final MutableClock clock = new MutableClock(NOW);

  private final ClockSettings clockSettings = ClockSettings.defaults().withClock(this.clock);

  private final ECKey inlineKey = key("inline-1");

  private final ECKey plainKey = key("plain-1");

  private final StubTransport transport = new StubTransport();

  private final JwksResolver resolver = new JwksResolver(new OidcHttpClient(this.transport,
      CacheSettings.of(new InMemoryCacheStore(this.clockSettings), this.clockSettings)), null, this.clockSettings);

  @Test
  void jwksBeforeJwksUri() throws Exception {
    this.transport.respondJson(JWKS_URI, new JWKSet(this.plainKey.toPublicJWK()).toString());
    final PeerJwks inline = this.resolver.resolve(OP, this.metadata(true, true));
    assertThat(inline.getRepresentation()).isEqualTo(JwksRepresentation.JWKS);
    assertThat(inline.hasKey("inline-1")).isTrue();
    assertThat(inline.getUri()).isNull();
    assertThat(inline.getObtained()).isEqualTo(NOW);
    assertThat(this.transport.requests).isEmpty();

    final PeerJwks fetched = this.resolver.resolve(OP, this.metadata(false, true));
    assertThat(fetched.getRepresentation()).isEqualTo(JwksRepresentation.JWKS_URI);
    assertThat(fetched.getUri()).isEqualTo(JWKS_URI);
    assertThat(fetched.hasKey("plain-1")).isTrue();
    assertThat(this.transport.requests).containsExactly("GET " + JWKS_URI);
    assertThat(this.transport.labels.getFirst().endpoint()).isEqualTo(OidcHttpClient.JWKS_URI);
    assertThat(this.transport.labels.getFirst().peer()).isEqualTo(OP);

    assertThat(JwksResolver.publishesKeys(this.metadata(false, true))).isTrue();
    assertThat(JwksResolver.publishesKeys(this.metadata(true, false))).isTrue();
    assertThat(JwksResolver.publishesKeys(this.metadata(false, false))).isFalse();
  }

  // The http URL is the point of the test
  @SuppressWarnings("HttpUrlsUsage")
  @Test
  void noKeys() {
    this.assertError(this.metadata(false, false), FetchError.Type.NO_ENDPOINT, "publishes no keys");
    this.assertError(Map.of("jwks_uri", "http://op.example.com/jwks.json"), FetchError.Type.NO_ENDPOINT, "jwks_uri");
    this.assertError(Map.of("jwks_uri", "https://op.example.com/jwks.json#f"), FetchError.Type.NO_ENDPOINT,
        "jwks_uri");
    this.assertError(Map.of("jwks_uri", "not a url"), FetchError.Type.NO_ENDPOINT, "jwks_uri");
  }

  @Test
  void invalidKeys() {
    this.assertError(Map.of("jwks", "x"), FetchError.Type.INVALID_RESPONSE, "not a JSON object");
    this.assertError(Map.of("jwks", Map.of("keys", 1)), FetchError.Type.INVALID_RESPONSE, "not a JWK Set");
    this.assertError(Map.of("jwks", new JWKSet(this.inlineKey).toJSONObject(false)),
        FetchError.Type.INVALID_RESPONSE, "private");
    final ECKey enc = new ECKey.Builder(key("enc-1")).keyUse(KeyUse.ENCRYPTION).build();
    this.assertError(
        Map.of("jwks", new JWKSet(List.of(enc.toPublicJWK(), this.inlineKey.toPublicJWK())).toJSONObject()),
        FetchError.Type.INVALID_RESPONSE, "use");

    this.transport.respondJson(JWKS_URI, new JWKSet(this.plainKey).toString(false));
    this.assertError(this.metadata(false, true), FetchError.Type.INVALID_RESPONSE, "private");
    assertThatThrownBy(() -> new JwksResolver(new OidcHttpClient(this.transport, null), Duration.ofSeconds(-1), null))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void refreshIsLimited() throws Exception {
    this.transport.respondJson(JWKS_URI, new JWKSet(this.plainKey.toPublicJWK()).toString());
    final Map<String, Object> metadata = this.metadata(false, true);
    final PeerJwks first = this.resolver.resolve(OP, metadata);
    assertThat(this.resolver.resolve(OP, metadata).hasKey("plain-1")).isTrue();
    assertThat(this.transport.requests).hasSize(1);

    this.clock.advance(Duration.ofMinutes(4));
    assertThat(this.resolver.refresh(first, OP, metadata)).isSameAs(first);
    assertThat(this.transport.requests).hasSize(1);

    this.clock.advance(Duration.ofMinutes(1));
    this.transport.respondJson(JWKS_URI, new JWKSet(key("plain-2").toPublicJWK()).toString());
    final PeerJwks second = this.resolver.refresh(first, OP, metadata);
    assertThat(second.hasKey("plain-2")).isTrue();
    assertThat(second.getObtained()).isEqualTo(NOW.plus(Duration.ofMinutes(5)));
    assertThat(this.transport.requests).hasSize(2);

    this.clock.advance(Duration.ofMinutes(5));
    this.transport.remove(JWKS_URI);
    assertThat(this.resolver.refresh(second, OP, metadata)).isSameAs(second);
  }

  @Test
  void peerJwksJson() throws Exception {
    final PeerJwks keys = new PeerJwks(new JWKSet(this.inlineKey), JwksRepresentation.JWKS, null, NOW);
    assertThat(keys.getKeys().getKeys()).allMatch(k -> !k.isPrivate());
    final PeerJwks parsed = PeerJwks.parse(keys.toJson());
    assertThat(parsed.getRepresentation()).isEqualTo(JwksRepresentation.JWKS);
    assertThat(parsed.getObtained()).isEqualTo(NOW);
    assertThat(parsed.hasKey("inline-1")).isTrue();
    assertThat(parsed.hasKey("other")).isFalse();
    assertThat(parsed.getUri()).isNull();
    final PeerJwks fetched = new PeerJwks(new JWKSet(this.plainKey), JwksRepresentation.JWKS_URI, JWKS_URI, NOW);
    assertThat(PeerJwks.parse(fetched.toJson()).getUri()).isEqualTo(JWKS_URI);
    assertThatThrownBy(() -> new PeerJwks(new JWKSet(), JwksRepresentation.JWKS, JWKS_URI, NOW))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new PeerJwks(new JWKSet(), JwksRepresentation.JWKS_URI, null, NOW))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> PeerJwks.parse("{}")).isInstanceOf(ParseException.class);
    assertThatThrownBy(() -> PeerJwks.parse(keys.toJson().replace("JWKS", "OTHER")))
        .isInstanceOf(ParseException.class);
    assertThat(JwksRepresentation.SIGNED_JWKS_URI.getParameterName()).isEqualTo("signed_jwks_uri");
  }

  @Test
  void signingAndEncryptionKeysWithUse() throws Exception {
    final ECKey enc = new ECKey.Builder(key("enc-1")).keyUse(KeyUse.ENCRYPTION).build();
    final ECKey sig = new ECKey.Builder(this.inlineKey).keyUse(KeyUse.SIGNATURE).build();
    assertThat(this.resolver.resolve(OP,
        Map.of("jwks", new JWKSet(List.of(enc.toPublicJWK(), sig.toPublicJWK())).toJSONObject())).hasKey("enc-1"))
        .isTrue();
  }

  private void assertError(final Map<String, Object> metadata, final FetchError.Type type, final String message) {
    assertThatThrownBy(() -> this.resolver.resolve(OP, metadata))
        .isInstanceOfSatisfying(FetchException.class, e -> assertThat(e.getError().type()).isEqualTo(type))
        .hasMessageContaining(message);
  }

  private Map<String, Object> metadata(final boolean inline, final boolean plain) {
    final Map<String, Object> metadata = new LinkedHashMap<>();
    if (inline) {
      metadata.put("jwks", new JWKSet(this.inlineKey.toPublicJWK()).toJSONObject());
    }
    if (plain) {
      metadata.put("jwks_uri", JWKS_URI.toString());
    }
    return metadata;
  }

  private static ECKey key(final String kid) {
    try {
      return new ECKeyGenerator(Curve.P_256).keyID(kid).generate();
    }
    catch (final Exception e) {
      throw new IllegalStateException(e);
    }
  }

}
