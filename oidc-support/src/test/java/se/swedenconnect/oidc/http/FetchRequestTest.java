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

import org.junit.jupiter.api.Test;
import se.swedenconnect.oidc.cache.CacheMode;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link FetchRequest} and {@link RequestLabel}.
 *
 * @author Martin Lindström
 */
class FetchRequestTest {

  private static final Instant NOW = Instant.parse("2026-11-19T12:00:00Z");

  private static final URI URL = URI.create("https://peer.example.com/document");

  @Test
  void defaults() throws Exception {
    final FetchRequest<String> request = FetchRequest.builder(new RequestLabel("document", null), URL,
        () -> "value").build();
    assertThat(request.getCacheKey()).isEqualTo(URL.toString());
    assertThat(request.getCache()).isNull();
    assertThat(request.getCacheMode()).isNull();
    assertThat(request.getExpirationTime().apply("value")).isNull();
    assertThat(request.getIssueTime().apply("value")).isNull();
    assertThat(request.getRefreshPeriod()).isNull();
    assertThat(request.getUsable().test("value")).isTrue();
    assertThat(request.getReplaced()).isNull();
    assertThat(request.getFetch().fetch()).isEqualTo("value");
    assertThat(request.getUri()).isEqualTo(URL);
  }

  @Test
  void settings() {
    final FetchRequest<String> request = FetchRequest.builder(new RequestLabel("document", null), URL,
            () -> "value")
        .cacheKey("key")
        .cacheMode(CacheMode.REFRESH)
        .expirationTime(value -> NOW)
        .issueTime(value -> NOW.minusSeconds(1))
        .refreshPeriod(Duration.ofHours(1))
        .usable(value -> false)
        .replaced((old, value) -> {
        })
        .build();
    assertThat(request.getCacheKey()).isEqualTo("key");
    assertThat(request.getCacheMode()).isEqualTo(CacheMode.REFRESH);
    assertThat(request.getExpirationTime().apply("value")).isEqualTo(NOW);
    assertThat(request.getIssueTime().apply("value")).isEqualTo(NOW.minusSeconds(1));
    assertThat(request.getRefreshPeriod()).isEqualTo(Duration.ofHours(1));
    assertThat(request.getUsable().test("value")).isFalse();
    assertThat(request.getReplaced()).isNotNull();
  }

  @Test
  void label() {
    assertThat(new RequestLabel("jwks_uri", "https://op.example.com").toString())
        .isEqualTo("jwks_uri of https://op.example.com");
    assertThat(new RequestLabel("jwks_uri", null).toString()).isEqualTo("jwks_uri");
    //noinspection DataFlowIssue
    assertThatThrownBy(() -> new RequestLabel(null, null)).isInstanceOf(NullPointerException.class);
  }

}
