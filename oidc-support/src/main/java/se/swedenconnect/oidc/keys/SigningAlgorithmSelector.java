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
 * Chooses the signing algorithm and the key when the peer's metadata leaves a choice. It is not called when a binding
 * registered algorithm or a default of the specification decides the algorithm.
 * <p>
 * {@link OrderedSigningAlgorithmSelector} is the default implementation. An application that wants to choose itself
 * implements this interface.
 * </p>
 *
 * @author Martin Lindström
 */
@FunctionalInterface
public interface SigningAlgorithmSelector {

  /**
   * Chooses one of the candidates.
   *
   * @param candidates the algorithms the peer accepts, each with a key of the application that can be used with it,
   *     in the order of the peer's list, which is never empty
   * @param requirements the type of JWT and what the peer's metadata says
   * @return one of the candidates
   * @throws KeySelectionException if none of the candidates can be used
   */
  @NonNull SigningCandidate select(final @NonNull List<SigningCandidate> candidates,
      final @NonNull SigningRequirements requirements) throws KeySelectionException;

}
