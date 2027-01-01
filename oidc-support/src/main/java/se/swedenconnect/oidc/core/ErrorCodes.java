/*
 * Copyright 2027 Sweden Connect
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
package se.swedenconnect.oidc.core;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidc.keys.KeySelectionException;
import se.swedenconnect.oidc.nimbus.metadata.MetadataException;

/**
 * The error codes of {@code oidc-support}. Every {@link OidcException} has an error code, which tells what kind of
 * error it is, for example, in an audit log. A code has the form {@code error.oidc.<code>}. The error codes of
 * {@code oidc-rp-support} are in {@code RpErrorCodes}.
 *
 * @author Martin Lindström
 */
public final class ErrorCodes {

  /** An error without a code of its own, for example, an unexpected exception that is caught. */
  public static final String GENERAL = "error.oidc.general";

  /** A fetch got an HTTP status that is not a success. */
  public static final String FETCH_HTTP_STATUS = "error.oidc.fetch-http-status";

  /** A fetch timed out. */
  public static final String FETCH_TIMEOUT = "error.oidc.fetch-timeout";

  /** A fetch could not connect, or the connection failed. */
  public static final String FETCH_CONNECTION_ERROR = "error.oidc.fetch-connection-error";

  /** A fetch got a response that could not be used. */
  public static final String FETCH_INVALID_RESPONSE = "error.oidc.fetch-invalid-response";

  /** The peer publishes no usable endpoint for a fetch. */
  public static final String FETCH_NO_ENDPOINT = "error.oidc.fetch-no-endpoint";

  /** The endpoint requires client authentication that cannot be given. */
  public static final String FETCH_AUTHENTICATION_REQUIRED = "error.oidc.fetch-authentication-required";

  /** No algorithm and key fit the requirements of signing, encryption, or decryption. */
  public static final String KEY_SELECTION_FAILED = "error.oidc.key-selection-failed";

  /** Metadata that is invalid, for example, metadata where a required parameter is missing. */
  public static final String INVALID_METADATA = "error.oidc.invalid-metadata";

  /**
   * Hidden constructor.
   */
  private ErrorCodes() {
  }

  /**
   * Gives the error code of an exception. This is the code of an {@link OidcException},
   * {@link #KEY_SELECTION_FAILED} for a {@link KeySelectionException}, {@link #INVALID_METADATA} for a
   * {@link MetadataException}, and {@link #GENERAL} for any other exception.
   *
   * @param exception the exception, or {@code null}
   * @return the error code
   */
  public static @NonNull String of(final @Nullable Throwable exception) {
    return switch (exception) {
      case final OidcException e -> e.getErrorCode();
      case final KeySelectionException ignored -> KEY_SELECTION_FAILED;
      case final MetadataException ignored -> INVALID_METADATA;
      case null, default -> GENERAL;
    };
  }

}
