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

import org.junit.jupiter.api.Test;
import se.swedenconnect.oidc.core.ClockSettings;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link CacheSettings}.
 *
 * @author Martin Lindström
 */
class CacheSettingsTest {

  private final CacheStore store = new InMemoryCacheStore(null);

  @Test
  void none() {
    final CacheSettings none = CacheSettings.none();
    assertThat(none.store()).isNull();
    assertThat(none.mode()).isEqualTo(CacheMode.NO_CACHE);
    assertThat(none.defaultTimeToLive()).isEqualTo(CacheSettings.DEFAULT_TIME_TO_LIVE);
    assertThat(none.jwksTimeToLive()).isEqualTo(CacheSettings.DEFAULT_JWKS_TIME_TO_LIVE);
    assertThat(none.metadataTimeToLive()).isEqualTo(CacheSettings.DEFAULT_METADATA_TIME_TO_LIVE);
    assertThat(none.refreshFactor()).isEqualTo(CacheSettings.DEFAULT_REFRESH_FACTOR);
    assertThat(none.retryDelay()).isEqualTo(CacheSettings.DEFAULT_RETRY_DELAY);
    assertThat(none.clockSettings()).isEqualTo(ClockSettings.defaults());
  }

  @Test
  void withStore() {
    final ClockSettings clockSettings = ClockSettings.defaults().withClockSkew(Duration.ofSeconds(5));
    final CacheSettings settings = CacheSettings.of(this.store, clockSettings);
    assertThat(settings.store()).isSameAs(this.store);
    assertThat(settings.mode()).isEqualTo(CacheMode.USE_CACHE);
    assertThat(settings.clockSettings()).isSameAs(clockSettings);
    assertThat(new CacheSettings(this.store, CacheMode.REFRESH_WITH_FALLBACK, Duration.ofMinutes(1),
        Duration.ofMinutes(2), Duration.ofMinutes(3), 1.0, Duration.ofSeconds(5), null))
        .satisfies(s -> {
          assertThat(s.mode()).isEqualTo(CacheMode.REFRESH_WITH_FALLBACK);
          assertThat(s.defaultTimeToLive()).isEqualTo(Duration.ofMinutes(1));
          assertThat(s.jwksTimeToLive()).isEqualTo(Duration.ofMinutes(2));
          assertThat(s.metadataTimeToLive()).isEqualTo(Duration.ofMinutes(3));
          assertThat(s.refreshFactor()).isEqualTo(1.0);
          assertThat(s.retryDelay()).isEqualTo(Duration.ofSeconds(5));
        });
    assertThat(new CacheSettings(this.store, CacheMode.NO_CACHE, null, null, null, null, null, null).mode())
        .isEqualTo(CacheMode.NO_CACHE);
  }

  @Test
  void invalidSettings() {
    assertThatThrownBy(() -> new CacheSettings(null, CacheMode.USE_CACHE, null, null, null, null, null, null))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("store");
    assertThatThrownBy(() -> new CacheSettings(this.store, null, Duration.ZERO, null, null, null, null, null))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("defaultTimeToLive");
    assertThatThrownBy(() -> new CacheSettings(this.store, null, null, Duration.ofSeconds(-1), null, null, null,
        null)).isInstanceOf(IllegalArgumentException.class).hasMessageContaining("jwksTimeToLive");
    assertThatThrownBy(() -> new CacheSettings(this.store, null, null, null, Duration.ZERO, null, null, null))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("metadataTimeToLive");
    assertThatThrownBy(() -> new CacheSettings(this.store, null, null, null, null, null, Duration.ZERO, null))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("retryDelay");
    for (final double factor : new double[] { 0, -0.5, 1.01, Double.NaN }) {
      assertThatThrownBy(() -> new CacheSettings(this.store, null, null, null, null, factor, null, null))
          .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("refreshFactor");
    }
  }

}
