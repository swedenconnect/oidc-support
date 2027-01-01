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
package se.swedenconnect.oidc.rp.authn;

import com.nimbusds.oauth2.sdk.ResponseType;
import com.nimbusds.oauth2.sdk.Scope;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.State;
import com.nimbusds.openid.connect.sdk.AuthenticationRequest;
import com.nimbusds.openid.connect.sdk.Nonce;
import jakarta.servlet.http.HttpSession;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidc.core.ClockSettings;

import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Test cases for {@link HttpSessionAuthenticationRequestStateStore}.
 *
 * @author Martin Lindström
 */
class HttpSessionAuthenticationRequestStateStoreTest {

  /** The current time of the tests. */
  private static final Instant NOW = Instant.parse("2026-12-31T12:00:00Z");

  /** The OpenID Provider's issuer. */
  private static final Issuer ISSUER = new Issuer("https://op.example.com");

  @Test
  void savedStateIsRemovedOnce() {
    final Map<String, Object> attributes = new LinkedHashMap<>();
    final HttpSessionAuthenticationRequestStateStore store = store(attributes, null);
    final AuthenticationRequestState state = state("one", NOW);
    store.save(state);
    assertThat(attributes).containsOnlyKeys(HttpSessionAuthenticationRequestStateStore.ATTRIBUTE_PREFIX + "one");
    assertThat(store.remove(new State("one"))).isSameAs(state);
    assertThat(store.remove(new State("one"))).isNull();
    assertThat(attributes).isEmpty();
  }

  @Test
  void severalStatesAreKept() {
    final HttpSessionAuthenticationRequestStateStore store = store(new LinkedHashMap<>(), null);
    final AuthenticationRequestState one = state("one", NOW);
    final AuthenticationRequestState two = state("two", NOW);
    store.save(one);
    store.save(two);
    assertThat(store.remove(new State("two"))).isSameAs(two);
    assertThat(store.remove(new State("one"))).isSameAs(one);
    assertThat(store.remove(new State("three"))).isNull();
  }

  @Test
  void expiredStateIsNotGiven() {
    final Map<String, Object> attributes = new LinkedHashMap<>();
    final HttpSessionAuthenticationRequestStateStore store = store(attributes, Duration.ofMinutes(5));
    attributes.put(HttpSessionAuthenticationRequestStateStore.ATTRIBUTE_PREFIX + "old",
        state("old", NOW.minus(Duration.ofMinutes(6))));
    assertThat(store.remove(new State("old"))).isNull();
    assertThat(attributes).isEmpty();
  }

  @Test
  void saveDropsExpiredStatesOnly() {
    final Map<String, Object> attributes = new LinkedHashMap<>();
    attributes.put("other", "value");
    attributes.put(HttpSessionAuthenticationRequestStateStore.ATTRIBUTE_PREFIX + "old",
        state("old", NOW.minus(Duration.ofMinutes(11))));
    attributes.put(HttpSessionAuthenticationRequestStateStore.ATTRIBUTE_PREFIX + "fresh",
        state("fresh", NOW.minus(Duration.ofMinutes(1))));
    store(attributes, Duration.ofMinutes(10)).save(state("new", NOW));
    assertThat(attributes).containsOnlyKeys("other",
        HttpSessionAuthenticationRequestStateStore.ATTRIBUTE_PREFIX + "fresh",
        HttpSessionAuthenticationRequestStateStore.ATTRIBUTE_PREFIX + "new");
  }

  @Test
  void withoutMaxAgeStatesAreKept() {
    final Map<String, Object> attributes = new LinkedHashMap<>();
    final AuthenticationRequestState old = state("old", NOW.minus(Duration.ofDays(1)));
    attributes.put(HttpSessionAuthenticationRequestStateStore.ATTRIBUTE_PREFIX + "old", old);
    final HttpSessionAuthenticationRequestStateStore store = store(attributes, null);
    store.save(state("new", NOW));
    assertThat(attributes).hasSize(2);
    assertThat(store.remove(new State("old"))).isSameAs(old);
  }

  @Test
  void invalidSettings() {
    final HttpSession session = session(new LinkedHashMap<>());
    assertThatThrownBy(() -> new HttpSessionAuthenticationRequestStateStore(session, Duration.ZERO, null))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new HttpSessionAuthenticationRequestStateStore(session, Duration.ofMinutes(-1), null))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void stateWithoutStateValue() {
    final AuthenticationRequest request = new AuthenticationRequest.Builder(ResponseType.CODE, new Scope("openid"),
        new ClientID("rp"), URI.create("https://rp.example.com/callback"))
        .endpointURI(URI.create(ISSUER.getValue() + "/authorize"))
        .nonce(new Nonce())
        .build();
    final AuthenticationRequestState state = new AuthenticationRequestState(request, ISSUER, null, NOW);
    assertThatThrownBy(() -> store(new LinkedHashMap<>(), null).save(state))
        .isInstanceOf(IllegalArgumentException.class);
  }

  /**
   * Gives a store on a session with the attributes, at the current time of the tests.
   *
   * @param attributes the attributes of the session
   * @param maxAge the maximum age, or {@code null} for none
   * @return the store
   */
  private static @NonNull HttpSessionAuthenticationRequestStateStore store(
      final @NonNull Map<String, Object> attributes, final @Nullable Duration maxAge) {
    return new HttpSessionAuthenticationRequestStateStore(session(attributes), maxAge,
        new ClockSettings(Clock.fixed(NOW, ZoneOffset.UTC), ClockSettings.DEFAULT_CLOCK_SKEW));
  }

  /**
   * Gives a session whose attributes are kept in a map.
   *
   * @param attributes the attributes
   * @return the session
   */
  private static @NonNull HttpSession session(final @NonNull Map<String, Object> attributes) {
    final HttpSession session = mock(HttpSession.class);
    when(session.getAttribute(anyString())).thenAnswer(invocation -> attributes.get(invocation.<String>getArgument(0)));
    when(session.getAttributeNames()).thenAnswer(invocation -> Collections.enumeration(attributes.keySet()));
    doAnswer(invocation -> attributes.put(invocation.getArgument(0), invocation.getArgument(1)))
        .when(session).setAttribute(anyString(), any());
    doAnswer(invocation -> attributes.remove(invocation.<String>getArgument(0)))
        .when(session).removeAttribute(anyString());
    return session;
  }

  /**
   * Gives a saved state.
   *
   * @param state the {@code state} value
   * @param created the time of the request
   * @return the saved state
   */
  private static @NonNull AuthenticationRequestState state(final @NonNull String state,
      final @NonNull Instant created) {
    final AuthenticationRequest request = new AuthenticationRequest.Builder(ResponseType.CODE, new Scope("openid"),
        new ClientID("rp"), URI.create("https://rp.example.com/callback"))
        .endpointURI(URI.create(ISSUER.getValue() + "/authorize"))
        .state(new State(state))
        .nonce(new Nonce())
        .build();
    return new AuthenticationRequestState(request, ISSUER, null, created);
  }

}
