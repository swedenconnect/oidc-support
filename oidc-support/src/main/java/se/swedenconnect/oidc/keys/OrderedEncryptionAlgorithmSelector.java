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
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.List;
import java.util.Objects;

/**
 * Chooses the first candidate in the order of the peer's lists, or in a default order when the peer has no list. For
 * one algorithm and method, the candidates come with the peer's keys whose {@code alg} is the algorithm first, then
 * the keys with {@code use} {@code enc}, and then the rest, each group in the order of the peer's JWK Set.
 * <p>
 * The default order of the algorithms gives {@code RSA-OAEP} for an RSA key and {@code ECDH-ES} for an EC key, with RSA
 * keys before EC keys, and then {@code dir} and the {@code A*KW} algorithms for a symmetric key. The default
 * encryption method is {@code A128CBC-HS256}, which RFC 7518 requires and which is the default of OpenID Connect
 * Dynamic Client Registration 1.0. The default orders hold all supported values, with these first, so that a key
 * that allows only another value, for example, through its {@code alg}, can still be used.
 * </p>
 *
 * @author Martin Lindström
 */
public class OrderedEncryptionAlgorithmSelector implements EncryptionAlgorithmSelector {

  /** The default order of the encryption algorithms, used when the peer has no list. */
  // RSA-OAEP is deprecated in Nimbus, but the Swedish OpenID Connect Profile and Sweden Connect require it
  @SuppressWarnings("deprecation")
  public static final List<JWEAlgorithm> DEFAULT_ALGORITHM_ORDER = List.of(
      JWEAlgorithm.RSA_OAEP, JWEAlgorithm.ECDH_ES,
      JWEAlgorithm.RSA_OAEP_256, JWEAlgorithm.RSA_OAEP_384, JWEAlgorithm.RSA_OAEP_512,
      JWEAlgorithm.ECDH_ES_A128KW, JWEAlgorithm.ECDH_ES_A192KW, JWEAlgorithm.ECDH_ES_A256KW,
      JWEAlgorithm.DIR, JWEAlgorithm.A128KW, JWEAlgorithm.A192KW, JWEAlgorithm.A256KW);

  /** The default order of the encryption methods, used when the peer has no list. */
  public static final List<EncryptionMethod> DEFAULT_METHOD_ORDER = List.of(
      EncryptionMethod.A128CBC_HS256, EncryptionMethod.A192CBC_HS384, EncryptionMethod.A256CBC_HS512,
      EncryptionMethod.A128GCM, EncryptionMethod.A192GCM, EncryptionMethod.A256GCM);

  /** The order of the algorithms when the peer has no list. */
  private final List<JWEAlgorithm> algorithmOrder;

  /** The order of the encryption methods when the peer has no list. */
  private final List<EncryptionMethod> methodOrder;

  /**
   * Creates a selector with the default orders.
   */
  public OrderedEncryptionAlgorithmSelector() {
    this(null, null);
  }

  /**
   * Creates a selector with the given orders, which are used when the peer has no list.
   *
   * @param algorithmOrder the algorithms in order of preference, or {@code null} for {@link #DEFAULT_ALGORITHM_ORDER}
   * @param methodOrder the encryption methods in order of preference, or {@code null} for
   *     {@link #DEFAULT_METHOD_ORDER}
   */
  public OrderedEncryptionAlgorithmSelector(final @Nullable List<JWEAlgorithm> algorithmOrder,
      final @Nullable List<EncryptionMethod> methodOrder) {
    this.algorithmOrder = algorithmOrder != null ? List.copyOf(algorithmOrder) : DEFAULT_ALGORITHM_ORDER;
    this.methodOrder = methodOrder != null ? List.copyOf(methodOrder) : DEFAULT_METHOD_ORDER;
  }

  /**
   * Gives the order of the algorithms used when the peer has no list.
   *
   * @return the algorithms in order of preference
   */
  public @NonNull List<JWEAlgorithm> getAlgorithmOrder() {
    return this.algorithmOrder;
  }

  /**
   * Gives the order of the encryption methods used when the peer has no list.
   *
   * @return the encryption methods in order of preference
   */
  public @NonNull List<EncryptionMethod> getMethodOrder() {
    return this.methodOrder;
  }

  /**
   * Chooses the first candidate in the order of the peer's lists, or in this selector's orders when the peer has no
   * list.
   */
  @Override
  public @NonNull EncryptionCandidate select(final @NonNull List<EncryptionCandidate> candidates,
      final @NonNull EncryptionRequirements requirements) throws KeySelectionException {
    Objects.requireNonNull(candidates, "candidates must not be null");
    Objects.requireNonNull(requirements, "requirements must not be null");
    final List<JWEAlgorithm> algorithms = requirements.supportedAlgorithms() != null
        ? requirements.supportedAlgorithms()
        : this.algorithmOrder;
    final List<EncryptionMethod> methods = requirements.supportedMethods() != null
        ? requirements.supportedMethods()
        : this.methodOrder;
    for (final JWEAlgorithm algorithm : algorithms) {
      for (final EncryptionMethod method : methods) {
        for (final EncryptionCandidate candidate : candidates) {
          if (candidate.algorithm().equals(algorithm) && candidate.method().equals(method)) {
            return candidate;
          }
        }
      }
    }
    throw new KeySelectionException("None of the algorithms and methods for the %s is in the order %s and %s"
        .formatted(requirements.label(), algorithms, methods));
  }

}
