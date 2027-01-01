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

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidc.core.OidcException;
import se.swedenconnect.oidc.nimbus.LibraryVersion;

import java.io.Serial;
import java.util.Objects;

/**
 * Exception for a failed fetch from a peer. The reason is given by a {@link FetchError}, and the error code is that of
 * its type.
 *
 * @author Martin Lindström
 */
public class FetchException extends OidcException {

  @Serial
  private static final long serialVersionUID = LibraryVersion.SERIAL_VERSION_UID;

  /** Why the fetch failed. */
  private final FetchError error;

  /**
   * Constructor. The message is taken from the error.
   *
   * @param error why the fetch failed
   */
  public FetchException(final @NonNull FetchError error) {
    this(error, null);
  }

  /**
   * Constructor. The message is taken from the error.
   *
   * @param error why the fetch failed
   * @param cause the cause, or {@code null}
   */
  public FetchException(final @NonNull FetchError error, final @Nullable Throwable cause) {
    super(Objects.requireNonNull(error, "error must not be null").type().getErrorCode(), error.toString(), cause);
    this.error = error;
  }

  /**
   * Gets why the fetch failed.
   *
   * @return the fetch error
   */
  public @NonNull FetchError getError() {
    return this.error;
  }

}
