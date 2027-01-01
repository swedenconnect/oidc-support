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

import com.nimbusds.oauth2.sdk.ErrorObject;
import org.jspecify.annotations.NonNull;
import se.swedenconnect.oidc.core.OidcException;
import se.swedenconnect.oidc.nimbus.LibraryVersion;
import se.swedenconnect.oidc.rp.RpErrorCodes;

import java.io.Serial;
import java.util.Objects;

/**
 * Exception for an error response from the OpenID Provider, OpenID Connect Core 1.0, Section 3.1.2.6, for example,
 * {@code access_denied}. Its error code is {@link RpErrorCodes#OP_ERROR_RESPONSE}, and the error of the OpenID
 * Provider is given by {@link #getError()}.
 *
 * @author Martin Lindström
 */
public class AuthenticationErrorResponseException extends OidcException {

  @Serial
  private static final long serialVersionUID = LibraryVersion.SERIAL_VERSION_UID;

  /** The error of the OpenID Provider. */
  private final ErrorObject error;

  /**
   * Constructor. The message is made from the error.
   *
   * @param error the error of the OpenID Provider
   */
  public AuthenticationErrorResponseException(final @NonNull ErrorObject error) {
    super(RpErrorCodes.OP_ERROR_RESPONSE, message(Objects.requireNonNull(error, "error must not be null")));
    this.error = error;
  }

  /**
   * Gives the error of the OpenID Provider, with its {@code error}, {@code error_description}, and {@code error_uri}.
   *
   * @return the error
   */
  public @NonNull ErrorObject getError() {
    return this.error;
  }

  /**
   * Makes the message of the exception.
   *
   * @param error the error of the OpenID Provider
   * @return the message
   */
  private static @NonNull String message(final @NonNull ErrorObject error) {
    return error.getDescription() != null
        ? "The OpenID Provider responded with the error %s: %s".formatted(error.getCode(), error.getDescription())
        : "The OpenID Provider responded with the error %s".formatted(error.getCode());
  }

}
