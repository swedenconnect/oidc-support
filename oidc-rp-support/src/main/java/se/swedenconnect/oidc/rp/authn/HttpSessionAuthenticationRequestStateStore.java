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

import com.nimbusds.oauth2.sdk.id.State;
import jakarta.servlet.http.HttpSession;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidc.core.ClockSettings;

import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * An {@link AuthenticationRequestStateStore} on the HTTP session of the user. It is created for the session of the
 * current request, and keeps each state in a session attribute of its own, named by its {@code state} value.
 * <p>
 * The states of the session are dropped when the session expires. A long-lived session may still hold states whose
 * requests never got a response. When a maximum age is given, each {@link #save(AuthenticationRequestState)} also
 * drops the states of the session that are older, and {@link #remove(State)} does not give a state that is older.
 * </p>
 *
 * @author Martin Lindström
 */
public class HttpSessionAuthenticationRequestStateStore implements AuthenticationRequestStateStore {

  /** The prefix of the names of the session attributes. */
  static final String ATTRIBUTE_PREFIX = HttpSessionAuthenticationRequestStateStore.class.getName() + ".";

  /** The HTTP session. */
  private final HttpSession session;

  /** The maximum age of a state, or {@code null} if the states are kept until the session expires. */
  private final @Nullable Duration maxAge;

  /** The clock settings. */
  private final ClockSettings clockSettings;

  /**
   * Constructor.
   *
   * @param session the HTTP session of the current request
   * @param maxAge the maximum age of a state, or {@code null} to keep the states until the session expires
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   * @throws IllegalArgumentException if the maximum age is zero or negative
   */
  public HttpSessionAuthenticationRequestStateStore(final @NonNull HttpSession session, final @Nullable Duration maxAge,
      final @Nullable ClockSettings clockSettings) throws IllegalArgumentException {
    this.session = Objects.requireNonNull(session, "session must not be null");
    if (maxAge != null && (maxAge.isZero() || maxAge.isNegative())) {
      throw new IllegalArgumentException("The maximum age must be positive");
    }
    this.maxAge = maxAge;
    this.clockSettings = clockSettings != null ? clockSettings : ClockSettings.defaults();
  }

  /**
   * Saves the state in the session and drops the states of the session that are older than the maximum age if one
   * is given.
   *
   * @param state the state to save
   * @throws IllegalArgumentException if the request of the state has no {@code state}
   */
  @Override
  public void save(final @NonNull AuthenticationRequestState state) throws IllegalArgumentException {
    Objects.requireNonNull(state, "state must not be null");
    final State value = state.getAuthenticationRequest().getState();
    if (value == null) {
      throw new IllegalArgumentException("The request of the state has no state");
    }
    this.dropExpired();
    this.session.setAttribute(ATTRIBUTE_PREFIX + value.getValue(), state);
  }

  /**
   * Removes the state saved under a {@code state} value and gives it, unless it is older than the maximum age, if one
   * is given.
   *
   * @param state the {@code state} value of the authentication response
   * @return the saved state, or {@code null} if there is no such state
   */
  @Override
  public @Nullable AuthenticationRequestState remove(final @NonNull State state) {
    Objects.requireNonNull(state, "state must not be null");
    final String name = ATTRIBUTE_PREFIX + state.getValue();
    final Object saved = this.session.getAttribute(name);
    this.session.removeAttribute(name);
    return saved instanceof final AuthenticationRequestState requestState && !this.isExpired(requestState)
        ? requestState
        : null;
  }

  /**
   * Drops the states of the session that are older than the maximum age.
   */
  private void dropExpired() {
    if (this.maxAge == null) {
      return;
    }
    final List<String> names = Collections.list(this.session.getAttributeNames());
    for (final String name : names) {
      if (name.startsWith(ATTRIBUTE_PREFIX)
          && this.session.getAttribute(name) instanceof final AuthenticationRequestState state
          && this.isExpired(state)) {
        this.session.removeAttribute(name);
      }
    }
  }

  /**
   * Tells whether a state is older than the maximum age if one is given.
   *
   * @param state the state
   * @return whether the state has expired
   */
  private boolean isExpired(final @NonNull AuthenticationRequestState state) {
    if (this.maxAge == null) {
      return false;
    }
    final Instant now = this.clockSettings.clock().instant();
    return state.getCreated().plus(this.maxAge).isBefore(now);
  }

}
