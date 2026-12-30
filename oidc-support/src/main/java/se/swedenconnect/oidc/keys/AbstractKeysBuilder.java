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

import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.security.credential.PkiCredential;

import java.util.List;
import java.util.Map;

/**
 * Base class for the builders that sign or encrypt with the application's keys. The keys are given as
 * {@link ApplicationKeys}, or as a {@link PkiCredential}, a {@link SymmetricKeyResolver}, or both, from which the
 * builder creates the {@link ApplicationKeys}. {@link ApplicationKeys} cannot be given together with a credential or
 * a resolver.
 *
 * @param <B> the type of the builder
 * @author Martin Lindström
 */
public abstract class AbstractKeysBuilder<B extends AbstractKeysBuilder<B>> {

  /** The application's keys, or {@code null}. */
  private ApplicationKeys applicationKeys;

  /** The application's credential, or {@code null}. */
  private PkiCredential credential;

  /** The resolver of symmetric keys, or {@code null}. */
  private SymmetricKeyResolver symmetricKeyResolver;

  /**
   * Constructor.
   */
  protected AbstractKeysBuilder() {
  }

  /**
   * Gives this builder.
   *
   * @return this builder
   */
  protected abstract @NonNull B self();

  /**
   * Sets the application's keys.
   *
   * @param applicationKeys the keys, or {@code null}
   * @return this builder
   */
  public @NonNull B applicationKeys(final @Nullable ApplicationKeys applicationKeys) {
    this.applicationKeys = applicationKeys;
    return this.self();
  }

  /**
   * Sets the application's credential, from which the builder creates the {@link ApplicationKeys}.
   *
   * @param credential the credential, or {@code null}
   * @return this builder
   */
  public @NonNull B credential(final @Nullable PkiCredential credential) {
    this.credential = credential;
    return this.self();
  }

  /**
   * Sets the resolver of symmetric keys, from which the builder creates the {@link ApplicationKeys}, alone or
   * together with a credential.
   *
   * @param symmetricKeyResolver the resolver, or {@code null}
   * @return this builder
   */
  public @NonNull B symmetricKeyResolver(final @Nullable SymmetricKeyResolver symmetricKeyResolver) {
    this.symmetricKeyResolver = symmetricKeyResolver;
    return this.self();
  }

  /**
   * Copies the keys of another builder to this builder.
   *
   * @param other the other builder
   */
  protected void copyKeys(final @NonNull AbstractKeysBuilder<?> other) {
    this.applicationKeys = other.applicationKeys;
    this.credential = other.credential;
    this.symmetricKeyResolver = other.symmetricKeyResolver;
  }

  /**
   * Gives the application's keys, as given or created from the credential and the resolver.
   *
   * @return the keys, or {@code null} if none were given
   * @throws IllegalStateException if {@link ApplicationKeys} were given together with a credential or a resolver
   */
  protected @Nullable ApplicationKeys getApplicationKeys() throws IllegalStateException {
    if (this.applicationKeys != null) {
      if (this.credential != null || this.symmetricKeyResolver != null) {
        throw new IllegalStateException(
            "The application keys cannot be given together with a credential or a symmetric key resolver");
      }
      return this.applicationKeys;
    }
    if (this.credential != null) {
      return new ApplicationKeys(this.credential, this.symmetricKeyResolver, null, null);
    }
    if (this.symmetricKeyResolver != null) {
      return new ApplicationKeys(this.symmetricKeyResolver, null, null);
    }
    return null;
  }

  /**
   * Gives the application's keys, as given or created from the credential and the resolver, for a JWT that must be
   * signed or encrypted.
   *
   * @param label the type of JWT, for example, {@code id_token}, for the message
   * @return the keys
   * @throws IllegalStateException if no keys were given, or {@link ApplicationKeys} were given together with a
   *     credential or a resolver
   */
  protected @NonNull ApplicationKeys requireApplicationKeys(final @NonNull String label)
      throws IllegalStateException {
    final ApplicationKeys keys = this.getApplicationKeys();
    if (keys == null) {
      throw new IllegalStateException("No keys of the application were given for the " + label);
    }
    return keys;
  }

  /**
   * Tells whether a value can be written as JSON, meaning that it is a string, a number, a boolean, a list of such
   * values, or a map with string keys and such values. Lists and maps may hold {@code null}.
   *
   * @param value the value
   * @return whether the value can be written as JSON
   */
  protected static boolean isJsonValue(final @Nullable Object value) {
    if (value == null || value instanceof String || value instanceof Number || value instanceof Boolean) {
      return true;
    }
    if (value instanceof final List<?> list) {
      return list.stream().allMatch(AbstractKeysBuilder::isJsonValue);
    }
    if (value instanceof final Map<?, ?> map) {
      return map.entrySet().stream().allMatch(e -> e.getKey() instanceof String && isJsonValue(e.getValue()));
    }
    return false;
  }

  /**
   * Gives the peer's keys for an encryption that the peer has registered. The peer's keys are not needed for
   * {@code dir} and the {@code A*KW} algorithms, which use a symmetric key.
   *
   * @param algorithm the registered algorithm
   * @param peerKeys the peer's keys, or {@code null} if none were given
   * @param label the type of JWT, for example, {@code id_token}, for the message
   * @return the peer's keys, which are empty when none were given for a symmetric algorithm
   * @throws KeySelectionException if the algorithm needs the peer's keys and none were given
   */
  protected static @NonNull JWKSet peerKeysForEncryption(final @NonNull JWEAlgorithm algorithm,
      final @Nullable JWKSet peerKeys, final @NonNull String label) throws KeySelectionException {
    if (peerKeys != null) {
      return peerKeys;
    }
    if (JWEAlgorithm.DIR.equals(algorithm) || JWEAlgorithm.Family.AES_KW.contains(algorithm)) {
      return new JWKSet();
    }
    throw new KeySelectionException("The %s must be encrypted with %s, which the peer has registered, and no keys of "
        .formatted(label, algorithm) + "the peer were given");
  }

}
