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

import org.jspecify.annotations.NonNull;

import java.util.List;

/**
 * Chooses the encryption algorithm, the encryption method, and the key when the peer's metadata leaves a choice. It is
 * not called when binding registered values decide them.
 * <p>
 * {@link OrderedEncryptionAlgorithmSelector} is the default implementation. An application that wants to choose
 * itself implements this interface.
 * </p>
 *
 * @author Martin Lindström
 */
@FunctionalInterface
public interface EncryptionAlgorithmSelector {

  /**
   * Chooses one of the candidates.
   *
   * @param candidates the algorithms and methods the peer accepts, each with a key that can be used with them, which
   *     is never empty
   * @param requirements the type of JWT and what the peer's metadata says
   * @return one of the candidates
   * @throws KeySelectionException if none of the candidates can be used
   */
  @NonNull EncryptionCandidate select(final @NonNull List<EncryptionCandidate> candidates,
      final @NonNull EncryptionRequirements requirements) throws KeySelectionException;

}
