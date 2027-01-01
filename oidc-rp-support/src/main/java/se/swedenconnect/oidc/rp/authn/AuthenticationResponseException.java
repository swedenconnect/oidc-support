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

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidc.core.OidcException;
import se.swedenconnect.oidc.nimbus.LibraryVersion;
import se.swedenconnect.oidc.rp.RpErrorCodes;

import java.io.Serial;

/**
 * Exception for an authentication response that cannot be processed, for example, a response whose {@code state}
 * does not match the saved request. Such a response comes from an attack or an error, and not from the OpenID
 * Provider's answer to the request. The reason is given by the error code, see {@link RpErrorCodes}.
 *
 * @author Martin Lindström
 */
public class AuthenticationResponseException extends OidcException {

  @Serial
  private static final long serialVersionUID = LibraryVersion.SERIAL_VERSION_UID;

  /**
   * Constructor.
   *
   * @param errorCode the error code, see {@link RpErrorCodes}
   * @param message the message
   */
  public AuthenticationResponseException(final @NonNull String errorCode, final @NonNull String message) {
    this(errorCode, message, null);
  }

  /**
   * Constructor.
   *
   * @param errorCode the error code, see {@link RpErrorCodes}
   * @param message the message
   * @param cause the cause, or {@code null}
   */
  public AuthenticationResponseException(final @NonNull String errorCode, final @NonNull String message,
      final @Nullable Throwable cause) {
    super(errorCode, message, cause);
  }

}
