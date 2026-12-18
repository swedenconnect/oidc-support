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

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * What the peer's metadata says about the encryption of a JWT to the peer, given to the {@code encrypt} and
 * {@code encryptIfPossible} methods of {@link ApplicationKeys} by the code that makes the JWT.
 * <p>
 * Binding registered values are always used, with the default encryption method when no method is registered. This is
 * the case when an OpenID Provider encrypts to a Relying Party that has registered, for example,
 * {@code id_token_encrypted_response_alg}. Registered values that are not binding, such as the Relying Party's
 * {@code request_object_encryption_alg}, are used if they are in the peer's lists and a key can be used with them.
 * Otherwise, the algorithm and the method are chosen by the {@link EncryptionAlgorithmSelector} among the values in the
 * peer's lists, or among all supported values if the peer has no list.
 * </p>
 *
 * @param label the type of JWT, for example, {@code id_token} or {@code request_object}. It names the JWT in log
 *     entries and exception messages, which read, for example, "Encrypted the id_token with ...". It is also given to
 *     the selector, which can use it to choose differently for different kinds of JWT
 * @param registeredAlgorithm the registered algorithm, or {@code null} if none is registered
 * @param registeredMethod the registered encryption method, or {@code null} if none is registered
 * @param binding whether the registered values must be used
 * @param supportedAlgorithms the algorithms the peer accepts, for example, the OP's
 *     {@code request_object_encryption_alg_values_supported}, or {@code null} if the peer has no list
 * @param supportedMethods the encryption methods the peer accepts, or {@code null} if the peer has no list
 * @param defaultMethod the encryption method the specification gives when none is registered, for example,
 *     {@code A128CBC-HS256}, or {@code null} if the specification gives none
 * @param peerMetadata the peer's metadata, for the selector
 * @param applicationId the application's identifier for the symmetric key, which is the issuer on an OpenID
 *     Provider and the {@code client_id} on a Relying Party, see {@link SymmetricKeyResolver}, or {@code null} if no
 *     symmetric key is to be used
 * @param peerId the peer's identifier for the symmetric key, which is the client's {@code client_id} on an OpenID
 *     Provider and the OpenID Provider's issuer on a Relying Party, see {@link SymmetricKeyResolver}, or {@code null}
 *     if no symmetric key is to be used
 * @author Martin Lindström
 */
public record EncryptionRequirements(
    @NonNull String label,
    @Nullable JWEAlgorithm registeredAlgorithm,
    @Nullable EncryptionMethod registeredMethod,
    boolean binding,
    @Nullable List<JWEAlgorithm> supportedAlgorithms,
    @Nullable List<EncryptionMethod> supportedMethods,
    @Nullable EncryptionMethod defaultMethod,
    @NonNull Map<String, Object> peerMetadata,
    @Nullable String applicationId,
    @Nullable String peerId) {

  /**
   * Constructor.
   *
   * @param label the type of JWT, for example, {@code id_token}, see the class documentation
   * @param registeredAlgorithm the registered algorithm, or {@code null}
   * @param registeredMethod the registered encryption method, or {@code null}
   * @param binding whether the registered values must be used
   * @param supportedAlgorithms the algorithms the peer accepts, or {@code null} if the peer has no list
   * @param supportedMethods the encryption methods the peer accepts, or {@code null} if the peer has no list
   * @param defaultMethod the default encryption method of the specification, or {@code null}
   * @param peerMetadata the peer's metadata, or {@code null} for none
   * @param applicationId the application's identifier for the symmetric key, or {@code null}
   * @param peerId the peer's identifier for the symmetric key, or {@code null}
   * @throws IllegalArgumentException if the values are binding, and no algorithm is registered, or if only one of
   *     {@code applicationId} and {@code peerId} is given
   */
  public EncryptionRequirements(final @NonNull String label, final @Nullable JWEAlgorithm registeredAlgorithm,
      final @Nullable EncryptionMethod registeredMethod, final boolean binding,
      final @Nullable List<JWEAlgorithm> supportedAlgorithms, final @Nullable List<EncryptionMethod> supportedMethods,
      final @Nullable EncryptionMethod defaultMethod, final @Nullable Map<String, Object> peerMetadata,
      final @Nullable String applicationId, final @Nullable String peerId) {
    this.label = Objects.requireNonNull(label, "label must not be null");
    if (applicationId == null ^ peerId == null) {
      throw new IllegalArgumentException("applicationId and peerId must both be given or both be null");
    }
    if (binding && registeredAlgorithm == null) {
      throw new IllegalArgumentException("Binding encryption requirements must have a registered algorithm");
    }
    this.registeredAlgorithm = registeredAlgorithm;
    this.registeredMethod = registeredMethod;
    this.binding = binding;
    this.supportedAlgorithms = supportedAlgorithms != null ? List.copyOf(supportedAlgorithms) : null;
    this.supportedMethods = supportedMethods != null ? List.copyOf(supportedMethods) : null;
    this.defaultMethod = defaultMethod;
    this.peerMetadata = peerMetadata != null
        ? Collections.unmodifiableMap(new LinkedHashMap<>(peerMetadata))
        : Map.of();
    this.applicationId = applicationId;
    this.peerId = peerId;
  }

  /**
   * Creates a builder.
   *
   * @param label the type of JWT, for example, {@code id_token}, see the class documentation
   * @return the builder
   */
  public static @NonNull Builder builder(final @NonNull String label) {
    return new Builder(Objects.requireNonNull(label, "label must not be null"));
  }

  /**
   * Builder for {@link EncryptionRequirements}. The values that are not set are {@code null}, and {@code binding} is
   * {@code false}.
   */
  public static final class Builder {

    /** The type of JWT. */
    private final String label;

    /** The registered algorithm. */
    private @Nullable JWEAlgorithm registeredAlgorithm;

    /** The registered encryption method. */
    private @Nullable EncryptionMethod registeredMethod;

    /** Whether the registered values must be used. */
    private boolean binding;

    /** The algorithms the peer accepts. */
    private @Nullable List<JWEAlgorithm> supportedAlgorithms;

    /** The encryption methods the peer accepts. */
    private @Nullable List<EncryptionMethod> supportedMethods;

    /** The default encryption method of the specification. */
    private @Nullable EncryptionMethod defaultMethod;

    /** The peer's metadata. */
    private @Nullable Map<String, Object> peerMetadata;

    /** The application's identifier for the symmetric key. */
    private @Nullable String applicationId;

    /** The peer's identifier for the symmetric key. */
    private @Nullable String peerId;

    /**
     * Constructor.
     *
     * @param label the type of JWT
     */
    private Builder(final @NonNull String label) {
      this.label = label;
    }

    /**
     * Sets the registered algorithm, for example, the Relying Party's {@code id_token_encrypted_response_alg}.
     *
     * @param registeredAlgorithm the registered algorithm, or {@code null} if none is registered
     * @return the builder
     */
    public @NonNull Builder registeredAlgorithm(final @Nullable JWEAlgorithm registeredAlgorithm) {
      this.registeredAlgorithm = registeredAlgorithm;
      return this;
    }

    /**
     * Sets the registered encryption method, for example, the Relying Party's {@code id_token_encrypted_response_enc}.
     *
     * @param registeredMethod the registered encryption method, or {@code null} if none is registered
     * @return the builder
     */
    public @NonNull Builder registeredMethod(final @Nullable EncryptionMethod registeredMethod) {
      this.registeredMethod = registeredMethod;
      return this;
    }

    /**
     * Sets whether the registered values must be used.
     *
     * @param binding whether the registered values must be used
     * @return the builder
     */
    public @NonNull Builder binding(final boolean binding) {
      this.binding = binding;
      return this;
    }

    /**
     * Sets the algorithms the peer accepts, for example, the OP's
     * {@code request_object_encryption_alg_values_supported}.
     *
     * @param supportedAlgorithms the algorithms, or {@code null} if the peer has no list
     * @return the builder
     */
    public @NonNull Builder supportedAlgorithms(final @Nullable List<JWEAlgorithm> supportedAlgorithms) {
      this.supportedAlgorithms = supportedAlgorithms;
      return this;
    }

    /**
     * Sets the encryption methods the peer accepts, for example, the OP's
     * {@code request_object_encryption_enc_values_supported}.
     *
     * @param supportedMethods the encryption methods, or {@code null} if the peer has no list
     * @return the builder
     */
    public @NonNull Builder supportedMethods(final @Nullable List<EncryptionMethod> supportedMethods) {
      this.supportedMethods = supportedMethods;
      return this;
    }

    /**
     * Sets the encryption method the specification gives when none is registered, for example, {@code A128CBC-HS256}.
     *
     * @param defaultMethod the default encryption method, or {@code null} if the specification gives none
     * @return the builder
     */
    public @NonNull Builder defaultMethod(final @Nullable EncryptionMethod defaultMethod) {
      this.defaultMethod = defaultMethod;
      return this;
    }

    /**
     * Sets the peer's metadata, for the selector.
     *
     * @param peerMetadata the peer's metadata, or {@code null} for none
     * @return the builder
     */
    public @NonNull Builder peerMetadata(final @Nullable Map<String, Object> peerMetadata) {
      this.peerMetadata = peerMetadata;
      return this;
    }

    /**
     * Sets the application's identifier for the symmetric key, which is the issuer on an OpenID Provider and the
     * {@code client_id} on a Relying Party. See {@link SymmetricKeyResolver}.
     *
     * @param applicationId the application's identifier, or {@code null} if no symmetric key is to be used
     * @return the builder
     */
    public @NonNull Builder applicationId(final @Nullable String applicationId) {
      this.applicationId = applicationId;
      return this;
    }

    /**
     * Sets the peer's identifier for the symmetric key, which is the client's {@code client_id} on an OpenID Provider
     * and the OpenID Provider's issuer on a Relying Party. See {@link SymmetricKeyResolver}.
     *
     * @param peerId the peer's identifier, or {@code null} if no symmetric key is to be used
     * @return the builder
     */
    public @NonNull Builder peerId(final @Nullable String peerId) {
      this.peerId = peerId;
      return this;
    }

    /**
     * Creates the requirements.
     *
     * @return the requirements
     * @throws IllegalArgumentException if the values are binding and no algorithm is registered, or if only one of
     *     {@code applicationId} and {@code peerId} is given
     */
    public @NonNull EncryptionRequirements build() throws IllegalArgumentException {
      return new EncryptionRequirements(this.label, this.registeredAlgorithm, this.registeredMethod, this.binding,
          this.supportedAlgorithms, this.supportedMethods, this.defaultMethod, this.peerMetadata, this.applicationId,
          this.peerId);
    }

  }

}
