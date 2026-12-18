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

import java.util.List;
import java.util.Objects;

/**
 * Chooses the first candidate in an order of signing algorithms, {@link #DEFAULT_ORDER} or the application's own
 * order. For one algorithm, the candidates come in the order in which credentials-support prefers the credentials,
 * so its rules decide among several credentials. Credentials without a usage are candidates only when no credential
 * with the usage {@code signing} can be used.
 * <p>
 * With the default order, an RSA key signs with {@code RS256} and an EC key with the {@code ES} algorithm of its curve
 * when the peer has no list. The {@code HS} algorithms come last, so that the application's credentials are used before
 * a symmetric key.
 * </p>
 *
 * @author Martin Lindström
 */
public class OrderedSigningAlgorithmSelector implements SigningAlgorithmSelector {

  /** The default order of the signing algorithms. */
  public static final List<JWSAlgorithm> DEFAULT_ORDER = List.of(
      JWSAlgorithm.ES256, JWSAlgorithm.ES384, JWSAlgorithm.ES512,
      JWSAlgorithm.RS256, JWSAlgorithm.RS384, JWSAlgorithm.RS512,
      JWSAlgorithm.PS256, JWSAlgorithm.PS384, JWSAlgorithm.PS512,
      JWSAlgorithm.HS256, JWSAlgorithm.HS384, JWSAlgorithm.HS512);

  /** The order of the algorithms. */
  private final List<JWSAlgorithm> order;

  /**
   * Creates a selector with {@link #DEFAULT_ORDER}.
   */
  public OrderedSigningAlgorithmSelector() {
    this(null);
  }

  /**
   * Creates a selector with the given order.
   *
   * @param order the algorithms in order of preference, or {@code null} for {@link #DEFAULT_ORDER}
   */
  public OrderedSigningAlgorithmSelector(final @Nullable List<JWSAlgorithm> order) {
    this.order = order != null ? List.copyOf(order) : DEFAULT_ORDER;
  }

  /**
   * Gives the order of the algorithms.
   *
   * @return the algorithms in order of preference
   */
  public @NonNull List<JWSAlgorithm> getOrder() {
    return this.order;
  }

  /**
   * Chooses the first candidate whose algorithm comes first in the order.
   */
  @Override
  public @NonNull SigningCandidate select(final @NonNull List<SigningCandidate> candidates,
      final @NonNull SigningRequirements requirements) throws KeySelectionException {
    Objects.requireNonNull(candidates, "candidates must not be null");
    Objects.requireNonNull(requirements, "requirements must not be null");
    for (final JWSAlgorithm algorithm : this.order) {
      for (final SigningCandidate candidate : candidates) {
        if (candidate.algorithm().equals(algorithm)) {
          return candidate;
        }
      }
    }
    throw new KeySelectionException("None of the algorithms %s for the %s is in the order %s".formatted(
        candidates.stream().map(SigningCandidate::algorithm).distinct().toList(), requirements.label(), this.order));
  }

}
