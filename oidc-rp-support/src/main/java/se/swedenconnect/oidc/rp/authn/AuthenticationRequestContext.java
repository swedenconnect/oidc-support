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

import com.nimbusds.jwt.JWT;
import com.nimbusds.openid.connect.sdk.AuthenticationRequest;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidc.core.UserAgentObject;

import java.util.Objects;

/**
 * An authentication request ready to be sent, with what the Relying Party needs to send it and to process the
 * response.
 *
 * @param userAgentObject the request as it is sent through the user's browser
 * @param request the authentication request as it is sent, which holds only the request object or its URI when a
 *     request object is used
 * @param state what the Relying Party saves until the response arrives
 * @param requestObject the request object, or {@code null} if none is used. When it is passed by reference, the
 *     application makes it available at the {@code request_uri} of the request.
 * @author Martin Lindström
 */
public record AuthenticationRequestContext(
    @NonNull UserAgentObject userAgentObject,
    @NonNull AuthenticationRequest request,
    @NonNull AuthenticationRequestState state,
    @Nullable JWT requestObject) {

  /**
   * Constructor.
   *
   * @param userAgentObject the request as it is sent through the user's browser
   * @param request the authentication request as it is sent
   * @param state what the Relying Party saves until the response arrives
   * @param requestObject the request object, or {@code null} if none is used
   */
  public AuthenticationRequestContext {
    Objects.requireNonNull(userAgentObject, "userAgentObject must not be null");
    Objects.requireNonNull(request, "request must not be null");
    Objects.requireNonNull(state, "state must not be null");
  }

}
