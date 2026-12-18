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

import com.nimbusds.jose.JWSAlgorithm;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.security.credential.PkiCredential;

import java.util.Objects;

/**
 * A signing algorithm and one of the application's keys that can be used with it, either a credential or a
 * symmetric key.
 *
 * @param algorithm the algorithm
 * @param credential the credential, or {@code null} for a symmetric key
 * @param symmetricKey the symmetric key, or {@code null} for a credential
 * @author Martin Lindström
 */
public record SigningCandidate(
    @NonNull JWSAlgorithm algorithm, @Nullable PkiCredential credential, @Nullable SymmetricKey symmetricKey) {

  /**
   * Constructor.
   *
   * @param algorithm the algorithm
   * @param credential the credential, or {@code null} for a symmetric key
   * @param symmetricKey the symmetric key, or {@code null} for a credential
   * @throws IllegalArgumentException unless exactly one of the credential and the symmetric key is given
   */
  public SigningCandidate {
    Objects.requireNonNull(algorithm, "algorithm must not be null");
    if ((credential == null) == (symmetricKey == null)) {
      throw new IllegalArgumentException("Exactly one of credential and symmetricKey must be given");
    }
  }

}
