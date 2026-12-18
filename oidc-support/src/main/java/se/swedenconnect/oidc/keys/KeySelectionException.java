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
package se.swedenconnect.oidc.keys;

import com.nimbusds.jose.JOSEException;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidc.nimbus.LibraryVersion;

import java.io.Serial;

/**
 * Thrown when no algorithm and key fit the requirements, or when a selector returns something that is not one of the
 * candidates. It extends {@link JOSEException}, so that a caller handles one exception type for signing, encryption,
 * and decryption.
 *
 * @author Martin Lindström
 */
public class KeySelectionException extends JOSEException {

  @Serial
  private static final long serialVersionUID = LibraryVersion.SERIAL_VERSION_UID;

  /**
   * Constructor.
   *
   * @param message the message
   */
  public KeySelectionException(final @NonNull String message) {
    super(message);
  }

  /**
   * Constructor.
   *
   * @param message the message
   * @param cause the cause, or {@code null}
   */
  public KeySelectionException(final @NonNull String message, final @Nullable Throwable cause) {
    super(message, cause);
  }

}
