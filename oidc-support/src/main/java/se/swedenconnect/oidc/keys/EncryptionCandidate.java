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

import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.Objects;

/**
 * An encryption algorithm, an encryption method, and one key that can be used with them, either one of the peer's
 * public keys or a symmetric key.
 *
 * @param algorithm the algorithm
 * @param method the encryption method
 * @param peerKey the peer's public key, or {@code null} for a symmetric key
 * @param symmetricKey the symmetric key, or {@code null} for a key of the peer
 * @author Martin Lindström
 */
public record EncryptionCandidate(
    @NonNull JWEAlgorithm algorithm, @NonNull EncryptionMethod method, @Nullable JWK peerKey,
    @Nullable SymmetricKey symmetricKey) {

  /**
   * Constructor.
   *
   * @param algorithm the algorithm
   * @param method the encryption method
   * @param peerKey the peer's public key, or {@code null} for a symmetric key
   * @param symmetricKey the symmetric key, or {@code null} for a key of the peer
   * @throws IllegalArgumentException unless exactly one of the peer's key and the symmetric key is given
   */
  public EncryptionCandidate {
    Objects.requireNonNull(algorithm, "algorithm must not be null");
    Objects.requireNonNull(method, "method must not be null");
    if ((peerKey == null) == (symmetricKey == null)) {
      throw new IllegalArgumentException("Exactly one of peerKey and symmetricKey must be given");
    }
  }

}
