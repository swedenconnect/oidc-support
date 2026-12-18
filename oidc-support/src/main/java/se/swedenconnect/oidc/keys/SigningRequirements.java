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

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * What the peer's metadata says about the signing algorithm of a JWT, given to
 * {@link ApplicationKeys#sign(com.nimbusds.jwt.JWTClaimsSet, com.nimbusds.jose.JOSEObjectType, SigningRequirements)}
 * by the code that makes the JWT.
 * <p>
 * A binding registered algorithm is always used. Without a registered algorithm, the default of the specification is
 * used if there is one. A registered algorithm that is not binding is used if a key can be used with it. Otherwise,
 * the algorithm is chosen by the {@link SigningAlgorithmSelector} among the algorithms in the peer's list, or among
 * all supported algorithms if the peer has no list.
 * </p>
 *
 * @param label the type of JWT, for example, {@code id_token} or {@code client_assertion}. It names the JWT in log
 *     entries and exception messages, which read, for example, "Signed the id_token with ...". It is also given to the
 *     selector, which can use it to choose differently for different kinds of JWT
 * @param registeredAlgorithm the registered algorithm, for example, the RP's {@code id_token_signed_response_alg}, or
 *     {@code null} if none is registered
 * @param binding whether the registered algorithm must be used
 * @param supportedAlgorithms the algorithms the peer accepts, for example, the OP's
 *     {@code request_object_signing_alg_values_supported}, or {@code null} if the peer has no list
 * @param defaultAlgorithm the algorithm the specification gives when none is registered, for example, {@code RS256}
 *     for ID tokens, or {@code null} if the specification gives none
 * @param peerMetadata the peer's metadata, for the selector
 * @param applicationId the application's identifier for the symmetric key, which is the issuer on an OpenID
 *     Provider and the {@code client_id} on a Relying Party, see {@link SymmetricKeyResolver}, or {@code null} if no
 *     symmetric key is to be used
 * @param peerId the peer's identifier for the symmetric key, which is the client's {@code client_id} on an OpenID
 *     Provider and the OpenID Provider's issuer on a Relying Party, see {@link SymmetricKeyResolver}, or
 *     {@code null} if no symmetric key is to be used
 * @author Martin Lindström
 */
public record SigningRequirements(
    @NonNull String label,
    @Nullable JWSAlgorithm registeredAlgorithm,
    boolean binding,
    @Nullable List<JWSAlgorithm> supportedAlgorithms,
    @Nullable JWSAlgorithm defaultAlgorithm,
    @NonNull Map<String, Object> peerMetadata,
    @Nullable String applicationId,
    @Nullable String peerId) {

  /**
   * Constructor.
   *
   * @param label the type of JWT, for example, {@code id_token}, see the class documentation
   * @param registeredAlgorithm the registered algorithm, or {@code null}
   * @param binding whether the registered algorithm must be used
   * @param supportedAlgorithms the algorithms the peer accepts, or {@code null} if the peer has no list
   * @param defaultAlgorithm the default of the specification, or {@code null}
   * @param peerMetadata the peer's metadata, or {@code null} for none
   * @param applicationId the application's identifier for the symmetric key, or {@code null}
   * @param peerId the peer's identifier for the symmetric key, or {@code null}
   * @throws IllegalArgumentException if the algorithm is binding and none is registered, or if only one of
   *     {@code applicationId} and {@code peerId} is given
   */
  public SigningRequirements(final @NonNull String label, final @Nullable JWSAlgorithm registeredAlgorithm,
      final boolean binding, final @Nullable List<JWSAlgorithm> supportedAlgorithms,
      final @Nullable JWSAlgorithm defaultAlgorithm, final @Nullable Map<String, Object> peerMetadata,
      final @Nullable String applicationId, final @Nullable String peerId) {
    this.label = Objects.requireNonNull(label, "label must not be null");
    if (binding && registeredAlgorithm == null) {
      throw new IllegalArgumentException("Binding signing requirements must have a registered algorithm");
    }
    if (applicationId == null ^ peerId == null) {
      throw new IllegalArgumentException("applicationId and peerId must both be given or both be null");
    }
    this.registeredAlgorithm = registeredAlgorithm;
    this.binding = binding;
    this.supportedAlgorithms = supportedAlgorithms != null ? List.copyOf(supportedAlgorithms) : null;
    this.defaultAlgorithm = defaultAlgorithm;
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
   * Builder for {@link SigningRequirements}. The values that are not set are {@code null}, and {@code binding} is
   * {@code false}.
   */
  public static final class Builder {

    /** The type of JWT. */
    private final String label;

    /** The registered algorithm. */
    private @Nullable JWSAlgorithm registeredAlgorithm;

    /** Whether the registered algorithm must be used. */
    private boolean binding;

    /** The algorithms the peer accepts. */
    private @Nullable List<JWSAlgorithm> supportedAlgorithms;

    /** The default algorithm of the specification. */
    private @Nullable JWSAlgorithm defaultAlgorithm;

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
     * Sets the registered algorithm, for example, the Relying Party's {@code id_token_signed_response_alg}.
     *
     * @param registeredAlgorithm the registered algorithm, or {@code null} if none is registered
     * @return the builder
     */
    public @NonNull Builder registeredAlgorithm(final @Nullable JWSAlgorithm registeredAlgorithm) {
      this.registeredAlgorithm = registeredAlgorithm;
      return this;
    }

    /**
     * Sets whether the registered algorithm must be used.
     *
     * @param binding whether the registered algorithm must be used
     * @return the builder
     */
    public @NonNull Builder binding(final boolean binding) {
      this.binding = binding;
      return this;
    }

    /**
     * Sets the algorithms the peer accepts, for example, the OP's {@code request_object_signing_alg_values_supported}.
     *
     * @param supportedAlgorithms the algorithms, or {@code null} if the peer has no list
     * @return the builder
     */
    public @NonNull Builder supportedAlgorithms(final @Nullable List<JWSAlgorithm> supportedAlgorithms) {
      this.supportedAlgorithms = supportedAlgorithms;
      return this;
    }

    /**
     * Sets the algorithm the specification gives when none is registered, for example, {@code RS256} for ID tokens.
     *
     * @param defaultAlgorithm the default algorithm, or {@code null} if the specification gives none
     * @return the builder
     */
    public @NonNull Builder defaultAlgorithm(final @Nullable JWSAlgorithm defaultAlgorithm) {
      this.defaultAlgorithm = defaultAlgorithm;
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
     * @throws IllegalArgumentException if the algorithm is binding and none is registered, or if only one of
     *     {@code applicationId} and {@code peerId} is given
     */
    public @NonNull SigningRequirements build() throws IllegalArgumentException {
      return new SigningRequirements(this.label, this.registeredAlgorithm, this.binding, this.supportedAlgorithms,
          this.defaultAlgorithm, this.peerMetadata, this.applicationId, this.peerId);
    }

  }

}
