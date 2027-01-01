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

import com.nimbusds.oauth2.sdk.AuthorizationCode;
import org.jspecify.annotations.NonNull;

/**
 * Processes the authentication response of the authorization code flow, OpenID Connect Core 1.0, Section 3.1.2.5,
 * against the saved state of the request.
 * <p>
 * The application gives the parameters of the response and the {@link AuthenticationRequestState} that it saved when
 * it built the request. An error response from the OpenID Provider is reported by
 * {@link AuthenticationErrorResponseException}, and a response that cannot be processed by
 * {@link AuthenticationResponseException}.
 * </p>
 *
 * @author Martin Lindström
 */
public interface AuthenticationResponseProcessor {

  /**
   * Processes an authentication response and gives its authorization code.
   *
   * @param response the received response
   * @param state the saved state of the request that the response answers
   * @return the authorization code
   * @throws AuthenticationErrorResponseException if the response is an error response from the OpenID Provider
   * @throws AuthenticationResponseException if the response cannot be processed
   * @throws IllegalArgumentException if the saved request has no {@code state}
   */
  @NonNull AuthorizationCode process(final @NonNull AuthenticationResponseParameters response,
      final @NonNull AuthenticationRequestState state)
      throws AuthenticationErrorResponseException, AuthenticationResponseException, IllegalArgumentException;

}
