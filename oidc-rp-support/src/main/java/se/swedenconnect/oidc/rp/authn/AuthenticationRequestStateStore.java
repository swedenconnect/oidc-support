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
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

/**
 * Keeps the states of the authentication requests that wait for a response. A user may have several logins going at
 * once, for example, in two browser tabs, so the states are kept by their {@code state} value. A state is removed when
 * its response is processed, so that a response cannot be used twice.
 * <p>
 * A request may never get a response, for example, when the user aborts at the OpenID Provider or closes the
 * browser. An implementation must therefore drop states after a maximum age, counted from
 * {@link AuthenticationRequestState#getCreated()}, by the means its storage offers, for example, the expiry of the
 * HTTP session or a time to live for each entry.
 * </p>
 * <p>
 * {@link HttpSessionAuthenticationRequestStateStore} implements the interface on the HTTP session. An
 * {@link AuthenticationResponseProcessor} does not use it. The application gives the processor the state it has
 * removed from the store.
 * </p>
 *
 * @author Martin Lindström
 */
public interface AuthenticationRequestStateStore {

  /**
   * Saves the state of an authentication request, under the {@code state} value of the request.
   *
   * @param state the state to save
   */
  void save(final @NonNull AuthenticationRequestState state);

  /**
   * Removes the state saved under a {@code state} value and gives it.
   *
   * @param state the {@code state} value of the authentication response
   * @return the saved state, or {@code null} if there is none
   */
  @Nullable AuthenticationRequestState remove(final @NonNull State state);

}
