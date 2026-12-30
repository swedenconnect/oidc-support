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
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEDecrypter;
import com.nimbusds.jose.JWEEncrypter;
import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.JWEObject;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.ECDHDecrypter;
import com.nimbusds.jose.crypto.ECDHEncrypter;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.RSADecrypter;
import com.nimbusds.jose.crypto.RSAEncrypter;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyOperation;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.EncryptedJWT;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.swedenconnect.security.credential.PkiCredential;
import se.swedenconnect.security.credential.PkiCredentialCollection;
import se.swedenconnect.security.credential.nimbus.JwkCredentialCollection;
import se.swedenconnect.security.credential.nimbus.JwkTransformerFunction;

import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.function.Function;
import java.util.function.Predicate;

/**
 * The application's own keys, for signing, encrypting to a peer, decrypting, and publishing the public keys.
 * <p>
 * The keys are given as a {@link PkiCredentialCollection}, a list of {@link PkiCredential} objects, or a single
 * {@link PkiCredential}. The symmetric keys that the application has in common with its peers, such as a
 * {@code client_secret}, are given by a {@link SymmetricKeyResolver}. An application may have credentials, a resolver,
 * or both. The algorithms and keys are chosen from the requirements that the code making the JWT reads from the peer's
 * metadata, and by the selectors when the metadata leaves a choice.
 * </p>
 * <p>
 * The supported signing algorithms are the {@code RS}, {@code PS}, {@code ES}, and {@code HS} algorithms of RFC 7518.
 * The supported encryption algorithms are {@code RSA-OAEP} and {@code RSA-OAEP-256} to {@code RSA-OAEP-512},
 * {@code ECDH-ES} and {@code ECDH-ES+A128KW} to {@code ECDH-ES+A256KW}, {@code dir}, and {@code A128KW} to
 * {@code A256KW}, with the {@code A*CBC-HS*} and {@code A*GCM} encryption methods.
 * </p>
 *
 * @author Martin Lindström
 */
public class ApplicationKeys {

  /** The supported signing algorithms. */
  public static final List<JWSAlgorithm> SUPPORTED_SIGNING_ALGORITHMS = List.of(
      JWSAlgorithm.RS256, JWSAlgorithm.RS384, JWSAlgorithm.RS512,
      JWSAlgorithm.PS256, JWSAlgorithm.PS384, JWSAlgorithm.PS512,
      JWSAlgorithm.ES256, JWSAlgorithm.ES384, JWSAlgorithm.ES512,
      JWSAlgorithm.HS256, JWSAlgorithm.HS384, JWSAlgorithm.HS512);

  /** The supported encryption algorithms. */
  // RSA-OAEP is deprecated in Nimbus, but the Swedish OpenID Connect Profile and Sweden Connect require it
  @SuppressWarnings("deprecation")
  public static final List<JWEAlgorithm> SUPPORTED_ENCRYPTION_ALGORITHMS = List.of(
      JWEAlgorithm.RSA_OAEP, JWEAlgorithm.RSA_OAEP_256, JWEAlgorithm.RSA_OAEP_384, JWEAlgorithm.RSA_OAEP_512,
      JWEAlgorithm.ECDH_ES, JWEAlgorithm.ECDH_ES_A128KW, JWEAlgorithm.ECDH_ES_A192KW, JWEAlgorithm.ECDH_ES_A256KW,
      JWEAlgorithm.DIR, JWEAlgorithm.A128KW, JWEAlgorithm.A192KW, JWEAlgorithm.A256KW);

  /** The supported encryption methods. */
  public static final List<EncryptionMethod> SUPPORTED_ENCRYPTION_METHODS = List.of(
      EncryptionMethod.A128CBC_HS256, EncryptionMethod.A192CBC_HS384, EncryptionMethod.A256CBC_HS512,
      EncryptionMethod.A128GCM, EncryptionMethod.A192GCM, EncryptionMethod.A256GCM);

  /** The content type of a nested JWT. */
  private static final String NESTED_JWT_CONTENT_TYPE = "JWT";

  /** The logger. */
  private static final Logger log = LoggerFactory.getLogger(ApplicationKeys.class);

  /** The application's credentials. */
  private final PkiCredentialCollection credentials;

  /** The function that gives the public JWK of a credential, also used for the key IDs. */
  private final JwkTransformerFunction jwkFunction;

  /** The JWK view of the credentials. */
  private final JwkCredentialCollection jwkCredentials;

  /** The resolver of symmetric keys, or {@code null} if the application has none. */
  private final SymmetricKeyResolver symmetricKeyResolver;

  /** The selector of the signing algorithm. */
  private final SigningAlgorithmSelector signingSelector;

  /** The selector of the encryption algorithm. */
  private final EncryptionAlgorithmSelector encryptionSelector;

  /**
   * Creates the keys from a single credential.
   *
   * @param credential the credential
   * @param symmetricKeyResolver the resolver of symmetric keys, or {@code null} if the application has none
   * @param signingSelector the selector of the signing algorithm, or {@code null} for an
   *     {@link OrderedSigningAlgorithmSelector} with the default order
   * @param encryptionSelector the selector of the encryption algorithm, or {@code null} for an
   *     {@link OrderedEncryptionAlgorithmSelector} with the default orders
   */
  public ApplicationKeys(final @NonNull PkiCredential credential,
      final @Nullable SymmetricKeyResolver symmetricKeyResolver,
      final @Nullable SigningAlgorithmSelector signingSelector,
      final @Nullable EncryptionAlgorithmSelector encryptionSelector) {
    this(List.of(Objects.requireNonNull(credential, "credential must not be null")), symmetricKeyResolver,
        signingSelector, encryptionSelector);
  }

  /**
   * Creates the keys from a list of credentials, which are put in a {@link PkiCredentialCollection}.
   *
   * @param credentials the credentials
   * @param symmetricKeyResolver the resolver of symmetric keys, or {@code null} if the application has none
   * @param signingSelector the selector of the signing algorithm, or {@code null} for an
   *     {@link OrderedSigningAlgorithmSelector} with the default order
   * @param encryptionSelector the selector of the encryption algorithm, or {@code null} for an
   *     {@link OrderedEncryptionAlgorithmSelector} with the default orders
   * @throws IllegalArgumentException if the list is empty and no resolver is given
   */
  public ApplicationKeys(final @NonNull List<PkiCredential> credentials,
      final @Nullable SymmetricKeyResolver symmetricKeyResolver,
      final @Nullable SigningAlgorithmSelector signingSelector,
      final @Nullable EncryptionAlgorithmSelector encryptionSelector) throws IllegalArgumentException {
    this(new PkiCredentialCollection(Objects.requireNonNull(credentials, "credentials must not be null")),
        symmetricKeyResolver, signingSelector, encryptionSelector);
  }

  /**
   * Creates the keys for an application that has only symmetric keys. Its JWK Set is empty.
   *
   * @param symmetricKeyResolver the resolver of symmetric keys
   * @param signingSelector the selector of the signing algorithm, or {@code null} for an
   *     {@link OrderedSigningAlgorithmSelector} with the default order
   * @param encryptionSelector the selector of the encryption algorithm, or {@code null} for an
   *     {@link OrderedEncryptionAlgorithmSelector} with the default orders
   */
  public ApplicationKeys(final @NonNull SymmetricKeyResolver symmetricKeyResolver,
      final @Nullable SigningAlgorithmSelector signingSelector,
      final @Nullable EncryptionAlgorithmSelector encryptionSelector) {
    this(List.of(), Objects.requireNonNull(symmetricKeyResolver, "symmetricKeyResolver must not be null"),
        signingSelector, encryptionSelector);
  }

  /**
   * Creates the keys from a collection of credentials.
   *
   * @param credentials the credentials
   * @param symmetricKeyResolver the resolver of symmetric keys, or {@code null} if the application has none
   * @param signingSelector the selector of the signing algorithm, or {@code null} for an
   *     {@link OrderedSigningAlgorithmSelector} with the default order
   * @param encryptionSelector the selector of the encryption algorithm, or {@code null} for an
   *     {@link OrderedEncryptionAlgorithmSelector} with the default orders
   * @throws IllegalArgumentException if the collection is empty and no resolver is given
   */
  public ApplicationKeys(final @NonNull PkiCredentialCollection credentials,
      final @Nullable SymmetricKeyResolver symmetricKeyResolver,
      final @Nullable SigningAlgorithmSelector signingSelector,
      final @Nullable EncryptionAlgorithmSelector encryptionSelector) throws IllegalArgumentException {
    this.credentials = Objects.requireNonNull(credentials, "credentials must not be null");
    if (this.credentials.getCredentials().isEmpty() && symmetricKeyResolver == null) {
      throw new IllegalArgumentException("The application must have credentials or a symmetric key resolver");
    }
    this.symmetricKeyResolver = symmetricKeyResolver;
    this.jwkFunction = JwkTransformerFunction.publicJwkFunction();
    this.jwkCredentials = new JwkCredentialCollection(this.credentials, this.jwkFunction);
    this.signingSelector = signingSelector != null ? signingSelector : new OrderedSigningAlgorithmSelector();
    this.encryptionSelector = encryptionSelector != null
        ? encryptionSelector
        : new OrderedEncryptionAlgorithmSelector();
  }

  /**
   * Gives the application's credentials.
   *
   * @return the credentials
   */
  public @NonNull PkiCredentialCollection getCredentials() {
    return this.credentials;
  }

  /**
   * Gives the JWK Set to publish, with the public keys of the credentials to publish.
   *
   * @return the JWK Set
   */
  public @NonNull JWKSet getJwkSet() {
    return this.jwkCredentials.getJwkSet();
  }

  /**
   * Signs a JWT. The algorithm and the key are chosen from the requirements, and by the
   * {@link SigningAlgorithmSelector} when the requirements leave a choice. The {@code kid} of the credential is set in
   * the header. No {@code kid} is set for a symmetric key, which is used for the {@code HS} algorithms when the
   * requirements give {@code applicationId} and {@code peerId} and the {@link SymmetricKeyResolver} has a key for them.
   *
   * @param claims the claims
   * @param type the {@code typ} header parameter, or {@code null}
   * @param requirements what the peer's metadata says about the signing algorithm
   * @return the signed JWT
   * @throws KeySelectionException if no algorithm and key fit the requirements
   * @throws JOSEException if the signing fails
   */
  public @NonNull SignedJWT sign(final @NonNull JWTClaimsSet claims, final @Nullable JOSEObjectType type,
      final @NonNull SigningRequirements requirements) throws KeySelectionException, JOSEException {
    Objects.requireNonNull(claims, "claims must not be null");
    return this.sign(algorithm -> claims, type, requirements);
  }

  /**
   * Signs a JWT whose claims depend on the signing algorithm, for example, an ID token with {@code at_hash}, which is
   * computed with the hash of the algorithm. The algorithm and the key are chosen as for
   * {@link #sign(JWTClaimsSet, JOSEObjectType, SigningRequirements)}, and the claims are then made for the chosen
   * algorithm.
   *
   * @param claims makes the claims for the chosen algorithm
   * @param type the {@code typ} header parameter, or {@code null}
   * @param requirements what the peer's metadata says about the signing algorithm
   * @return the signed JWT
   * @throws KeySelectionException if no algorithm and key fit the requirements
   * @throws JOSEException if the signing fails
   */
  public @NonNull SignedJWT sign(final @NonNull Function<JWSAlgorithm, JWTClaimsSet> claims,
      final @Nullable JOSEObjectType type, final @NonNull SigningRequirements requirements)
      throws KeySelectionException, JOSEException {
    Objects.requireNonNull(claims, "claims must not be null");
    Objects.requireNonNull(requirements, "requirements must not be null");
    final SymmetricKeySource symmetricKey =
        this.symmetricKeySource(requirements.applicationId(), requirements.peerId());
    final SigningCandidate candidate = this.selectSigning(requirements, symmetricKey);
    final JWSHeader.Builder header = new JWSHeader.Builder(candidate.algorithm()).type(type);
    final JWSSigner signer;
    final String keyName;
    if (candidate.credential() != null) {
      final String keyId = this.keyId(candidate.credential());
      header.keyID(keyId);
      signer = createSigner(candidate.credential());
      keyName = "the credential " + keyId;
    }
    else {
      signer = Objects.requireNonNull(candidate.symmetricKey()).signer(candidate.algorithm());
      keyName = "the symmetric key " + symmetricKey.describe();
    }
    final SignedJWT jwt = new SignedJWT(header.build(),
        Objects.requireNonNull(claims.apply(candidate.algorithm()), "claims must not give null"));
    jwt.sign(signer);
    log.debug("Signed the {} with {} and {}", requirements.label(), candidate.algorithm(), keyName);
    return jwt;
  }

  /**
   * Encrypts a signed JWT to a peer, as a nested JWT with the content type {@code JWT}. The algorithm, the encryption
   * method, and the key are chosen from the requirements, and by the {@link EncryptionAlgorithmSelector} when the
   * requirements leave a choice. The {@code kid} of the peer's key is set in the header. A symmetric key is used for
   * {@code dir} and the {@code A*KW} algorithms when the requirements give {@code applicationId} and {@code peerId}
   * and the {@link SymmetricKeyResolver} has a key for them.
   *
   * @param jwt the signed JWT
   * @param requirements what the peer's metadata says about the encryption
   * @param peerKeys the peer's public keys
   * @return the encrypted JWT
   * @throws KeySelectionException if no algorithm, method, and key fit the requirements
   * @throws JOSEException if the encryption fails
   */
  public @NonNull JWEObject encrypt(final @NonNull SignedJWT jwt, final @NonNull EncryptionRequirements requirements,
      final @NonNull JWKSet peerKeys) throws KeySelectionException, JOSEException {
    Objects.requireNonNull(jwt, "jwt must not be null");
    return this.encrypt(requirements, peerKeys, NESTED_JWT_CONTENT_TYPE, header -> new JWEObject(header,
        new Payload(jwt)));
  }

  /**
   * Encrypts claims to a peer, as a JWT that is encrypted but not signed. This is used when the peer asks for
   * encryption only, for example, a user info response when the Relying Party has registered
   * {@code userinfo_encrypted_response_alg} but not {@code userinfo_signed_response_alg}. The algorithm, the
   * encryption method, and the key are chosen as for {@link #encrypt(SignedJWT, EncryptionRequirements, JWKSet)}.
   *
   * @param claims the claims
   * @param requirements what the peer's metadata says about the encryption
   * @param peerKeys the peer's public keys
   * @return the encrypted JWT
   * @throws KeySelectionException if no algorithm, method, and key fit the requirements
   * @throws JOSEException if the encryption fails
   */
  public @NonNull EncryptedJWT encrypt(final @NonNull JWTClaimsSet claims,
      final @NonNull EncryptionRequirements requirements, final @NonNull JWKSet peerKeys)
      throws KeySelectionException, JOSEException {
    Objects.requireNonNull(claims, "claims must not be null");
    return this.encrypt(requirements, peerKeys, null, header -> new EncryptedJWT(header, claims));
  }

  /**
   * Encrypts a signed JWT to a peer, as {@link #encrypt(SignedJWT, EncryptionRequirements, JWKSet)} does, but gives
   * {@code null} instead of failing when no algorithm, method, and key fit the requirements. The JWT is then sent
   * signed only. This is meant for the request object, which the OpenID Provider accepts without encryption.
   *
   * @param jwt the signed JWT
   * @param requirements what the peer's metadata says about the encryption
   * @param peerKeys the peer's public keys
   * @return the encrypted JWT, or {@code null} if encryption is not possible
   * @throws JOSEException if the encryption fails
   */
  public @Nullable JWEObject encryptIfPossible(final @NonNull SignedJWT jwt,
      final @NonNull EncryptionRequirements requirements, final @NonNull JWKSet peerKeys) throws JOSEException {
    try {
      return this.encrypt(jwt, requirements, peerKeys);
    }
    catch (final KeySelectionException e) {
      log.debug("The {} is not encrypted and is sent signed only: {}", requirements.label(), e.getMessage());
      return null;
    }
  }

  /**
   * Encrypts claims to a peer, as {@link #encrypt(JWTClaimsSet, EncryptionRequirements, JWKSet)} does, but gives
   * {@code null} instead of failing when no algorithm, method, and key fit the requirements. The claims are then sent
   * neither signed nor encrypted. This is meant for a request object that is not signed, which the OpenID Provider
   * accepts without encryption.
   *
   * @param claims the claims
   * @param requirements what the peer's metadata says about the encryption
   * @param peerKeys the peer's public keys
   * @return the encrypted JWT, or {@code null} if encryption is not possible
   * @throws JOSEException if the encryption fails
   */
  public @Nullable EncryptedJWT encryptIfPossible(final @NonNull JWTClaimsSet claims,
      final @NonNull EncryptionRequirements requirements, final @NonNull JWKSet peerKeys) throws JOSEException {
    try {
      return this.encrypt(claims, requirements, peerKeys);
    }
    catch (final KeySelectionException e) {
      log.debug("The {} is not encrypted and is sent unsigned: {}", requirements.label(), e.getMessage());
      return null;
    }
  }

  /**
   * Chooses the algorithm, the method, and the key, and encrypts.
   *
   * @param requirements what the peer's metadata says about the encryption
   * @param peerKeys the peer's public keys
   * @param contentType the {@code cty} header parameter, or {@code null}
   * @param create creates the JWE from its header
   * @param <T> the type of the JWE
   * @return the encrypted JWE
   * @throws KeySelectionException if no algorithm, method, and key fit the requirements
   * @throws JOSEException if the encryption fails
   */
  private <T extends JWEObject> @NonNull T encrypt(final @NonNull EncryptionRequirements requirements,
      final @NonNull JWKSet peerKeys, final @Nullable String contentType,
      final @NonNull Function<JWEHeader, T> create) throws KeySelectionException, JOSEException {
    Objects.requireNonNull(requirements, "requirements must not be null");
    Objects.requireNonNull(peerKeys, "peerKeys must not be null");
    final SymmetricKeySource symmetricKey =
        this.symmetricKeySource(requirements.applicationId(), requirements.peerId());
    final EncryptionCandidate candidate = this.selectEncryption(requirements, peerKeys, symmetricKey);
    final JWEHeader.Builder header = new JWEHeader.Builder(candidate.algorithm(), candidate.method())
        .contentType(contentType);
    final JWEEncrypter encrypter;
    final String keyName;
    if (candidate.peerKey() != null) {
      header.keyID(candidate.peerKey().getKeyID());
      encrypter = createEncrypter(candidate.peerKey());
      keyName = "the peer's key " + candidate.peerKey().getKeyID();
    }
    else {
      encrypter = Objects.requireNonNull(candidate.symmetricKey())
          .encrypter(candidate.algorithm(), candidate.method());
      keyName = "the symmetric key " + symmetricKey.describe();
    }
    final T jwe = create.apply(header.build());
    jwe.encrypt(encrypter);
    log.debug("Encrypted the {} with {}, {}, and {}", requirements.label(), candidate.algorithm(), candidate.method(),
        keyName);
    return jwe;
  }

  /**
   * Decrypts a JWE with the application's credentials. A JWE with {@code dir} or an {@code A*KW} algorithm, which
   * needs a symmetric key, cannot be decrypted with this method, see
   * {@link #decrypt(JWEObject, String, String)}.
   * <p>
   * With a {@code kid} in the header, the credential with that key ID is used. Without a {@code kid}, the credentials
   * for encryption whose key type fits the algorithm are tried in the order of
   * {@link PkiCredentialCollection#getCredentialsForEncryption()}, and the first that decrypts is used.
   * </p>
   *
   * @param jwe the JWE
   * @return the decrypted payload
   * @throws KeySelectionException if the algorithm is not supported, or no key can decrypt the JWE
   * @throws JOSEException if the decryption fails
   */
  public @NonNull Payload decrypt(final @NonNull JWEObject jwe) throws KeySelectionException, JOSEException {
    return this.decrypt(jwe, this.symmetricKeySource(null, null));
  }

  /**
   * Decrypts a JWE with the application's credentials, as {@link #decrypt(JWEObject)} does, or with the symmetric key
   * that the {@link SymmetricKeyResolver} gives for {@code applicationId} and {@code peerId} when the JWE uses
   * {@code dir} or an {@code A*KW} algorithm.
   *
   * @param jwe the JWE
   * @param applicationId the application's identifier for the symmetric key, which is the issuer on an OpenID Provider
   *     and the {@code client_id} on a Relying Party, see {@link SymmetricKeyResolver}
   * @param peerId the peer's identifier for the symmetric key, which is the client's {@code client_id} on an OpenID
   *     Provider and the OpenID Provider's issuer on a Relying Party, see {@link SymmetricKeyResolver}
   * @return the decrypted payload
   * @throws KeySelectionException if the algorithm is not supported, or no key can decrypt the JWE
   * @throws JOSEException if the decryption fails
   */
  public @NonNull Payload decrypt(final @NonNull JWEObject jwe, final @NonNull String applicationId,
      final @NonNull String peerId) throws KeySelectionException, JOSEException {
    return this.decrypt(jwe, this.symmetricKeySource(
        Objects.requireNonNull(applicationId, "applicationId must not be null"),
        Objects.requireNonNull(peerId, "peerId must not be null")));
  }

  /**
   * Decrypts a JWE.
   *
   * @param jwe the JWE
   * @param symmetricKey the source of the symmetric key
   * @return the decrypted payload
   * @throws KeySelectionException if the algorithm is not supported, or no key can decrypt the JWE
   * @throws JOSEException if the decryption fails
   */
  private @NonNull Payload decrypt(final @NonNull JWEObject jwe, final @NonNull SymmetricKeySource symmetricKey)
      throws KeySelectionException, JOSEException {
    Objects.requireNonNull(jwe, "jwe must not be null");
    final JWEAlgorithm algorithm = jwe.getHeader().getAlgorithm();
    final EncryptionMethod method = jwe.getHeader().getEncryptionMethod();
    if (!SUPPORTED_ENCRYPTION_ALGORITHMS.contains(algorithm) || !SUPPORTED_ENCRYPTION_METHODS.contains(method)) {
      throw new KeySelectionException("%s with %s is not supported for decryption".formatted(algorithm, method));
    }
    if (usesSymmetricKey(algorithm)) {
      final SymmetricKey key = symmetricKey.get();
      if (key == null) {
        throw new KeySelectionException("Decrypting with %s needs a symmetric key, and there is none %s"
            .formatted(algorithm, symmetricKey.describe()));
      }
      jwe.decrypt(key.decrypter(algorithm, method));
      log.debug("Decrypted a JWE with {}, {}, and the symmetric key {}", algorithm, method, symmetricKey.describe());
      return jwe.getPayload();
    }
    final List<PkiCredential> candidates =
        this.credentials.getCredentialsForEncryption(c -> fitsKeyType(algorithm, c.getPublicKey()));
    final String keyId = jwe.getHeader().getKeyID();
    if (keyId != null) {
      final PkiCredential credential = candidates.stream()
          .filter(c -> keyId.equals(this.keyId(c)))
          .findFirst()
          .orElseThrow(() -> new KeySelectionException(
              "No credential for decryption with %s has the key ID %s".formatted(algorithm, keyId)));
      jwe.decrypt(createDecrypter(credential));
      log.debug("Decrypted a JWE with {}, {}, and the credential {}", algorithm, method, keyId);
      return jwe.getPayload();
    }
    JOSEException failure = null;
    for (final PkiCredential credential : candidates) {
      try {
        jwe.decrypt(createDecrypter(credential));
        log.debug("Decrypted a JWE without kid with {}, {}, and the credential {}", algorithm, method,
            this.keyId(credential));
        return jwe.getPayload();
      }
      catch (final JOSEException e) {
        log.trace("The credential {} cannot decrypt a JWE with {}: {}", this.keyId(credential), algorithm,
            e.getMessage());
        failure = e;
      }
    }
    throw new KeySelectionException(
        "None of the %d credentials for decryption with %s can decrypt the JWE".formatted(candidates.size(), algorithm),
        failure);
  }

  /**
   * Chooses the signing algorithm and the key.
   *
   * @param requirements the requirements
   * @param symmetricKey the source of the symmetric key
   * @return the chosen candidate
   * @throws KeySelectionException if no algorithm and key fit the requirements
   */
  private @NonNull SigningCandidate selectSigning(final @NonNull SigningRequirements requirements,
      final @NonNull SymmetricKeySource symmetricKey) throws KeySelectionException {
    final JWSAlgorithm registered = requirements.registeredAlgorithm();
    final JWSAlgorithm required = registered != null && requirements.binding()
        ? registered
        : registered == null ? requirements.defaultAlgorithm() : null;
    if (required != null) {
      if (!SUPPORTED_SIGNING_ALGORITHMS.contains(required)) {
        throw new KeySelectionException("The %s for the %s is not supported".formatted(required, requirements.label()));
      }
      final List<SigningCandidate> candidates = this.signingCandidates(List.of(required), symmetricKey);
      if (candidates.isEmpty() && JWSAlgorithm.Family.HMAC_SHA.contains(required) && symmetricKey.get() == null) {
        throw new KeySelectionException("The %s must be signed with %s, and there is no symmetric key %s"
            .formatted(requirements.label(), required, symmetricKey.describe()));
      }
      return candidates.stream()
          .findFirst()
          .orElseThrow(() -> new KeySelectionException("No key of the application can sign the %s with %s, which %s"
              .formatted(requirements.label(), required, registered != null
                  ? "the peer has registered"
                  : "the specification gives as the default")));
    }
    if (registered != null) {
      final List<SigningCandidate> preferred = this.signingCandidates(List.of(registered), symmetricKey);
      if (!preferred.isEmpty()) {
        return preferred.getFirst();
      }
      log.debug("No key of the application can sign the {} with the registered {}, choosing another algorithm",
          requirements.label(), registered);
    }
    final List<JWSAlgorithm> algorithms = requirements.supportedAlgorithms() != null
        ? requirements.supportedAlgorithms()
        : SUPPORTED_SIGNING_ALGORITHMS;
    final List<SigningCandidate> candidates = this.signingCandidates(algorithms, symmetricKey);
    if (candidates.isEmpty()) {
      throw new KeySelectionException("No key of the application can sign the %s with any of %s"
          .formatted(requirements.label(), algorithms));
    }
    final SigningCandidate selected = this.signingSelector.select(candidates, requirements);
    if (!candidates.contains(selected)) {
      throw new KeySelectionException("The selected %s is not one of the candidates for the %s"
          .formatted(selected.algorithm(), requirements.label()));
    }
    return selected;
  }

  /**
   * Gives the candidates for signing with the given algorithms, in their order. For one algorithm, the credentials
   * come in the order in which credentials-support prefers them. As in credentials-support, credentials without a
   * usage are candidates only when no credential with the usage {@code signing} can sign with any of the algorithms.
   *
   * @param algorithms the algorithms
   * @param symmetricKey the source of the symmetric key
   * @return the candidates, which may be empty
   */
  private @NonNull List<SigningCandidate> signingCandidates(final @NonNull List<JWSAlgorithm> algorithms,
      final @NonNull SymmetricKeySource symmetricKey) {
    final List<SigningCandidate> candidates = new ArrayList<>();
    for (final JWSAlgorithm algorithm : algorithms) {
      if (!SUPPORTED_SIGNING_ALGORITHMS.contains(algorithm)) {
        continue;
      }
      if (JWSAlgorithm.Family.HMAC_SHA.contains(algorithm)) {
        final SymmetricKey key = symmetricKey.get();
        if (key != null && key.supports(algorithm)) {
          candidates.add(new SigningCandidate(algorithm, null, key));
        }
        continue;
      }
      final Predicate<PkiCredential> fits = JwkCredentialCollection.supportsAlgorithm(algorithm)
          .and(this::jwkAllowsSigning);
      final List<PkiCredential> found = new ArrayList<>();
      PkiCredential credential;
      while ((credential = this.credentials.getCredentialForSigning(
          fits.and(c -> found.stream().noneMatch(f -> f == c)))) != null) {
        found.add(credential);
        candidates.add(new SigningCandidate(algorithm, credential, null));
      }
    }
    final boolean signingUsage = candidates.stream()
        .anyMatch(c -> c.credential() != null && PkiCredentialCollection.signatureUsage.test(c.credential()));
    if (signingUsage) {
      candidates.removeIf(c -> c.credential() != null && PkiCredentialCollection.unspecifiedUsage.test(c.credential()));
    }
    return candidates;
  }

  /**
   * Chooses the encryption algorithm, the method, and the key.
   *
   * @param requirements the requirements
   * @param peerKeys the peer's keys
   * @param symmetricKey the source of the symmetric key
   * @return the chosen candidate
   * @throws KeySelectionException if no algorithm, method, and key fit the requirements
   */
  private @NonNull EncryptionCandidate selectEncryption(final @NonNull EncryptionRequirements requirements,
      final @NonNull JWKSet peerKeys, final @NonNull SymmetricKeySource symmetricKey) throws KeySelectionException {
    final List<JWK> keys = peerKeys.getKeys();
    final JWEAlgorithm registered = requirements.registeredAlgorithm();
    if (registered != null) {
      final EncryptionMethod method = requirements.registeredMethod() != null
          ? requirements.registeredMethod()
          : requirements.defaultMethod();
      if (requirements.binding()) {
        if (!SUPPORTED_ENCRYPTION_ALGORITHMS.contains(registered)
            || method != null && !SUPPORTED_ENCRYPTION_METHODS.contains(method)) {
          throw new KeySelectionException("%s with %s for the %s is not supported"
              .formatted(registered, method, requirements.label()));
        }
        if (method == null) {
          throw new KeySelectionException("No encryption method is registered or given as default for the "
              + requirements.label());
        }
        final List<EncryptionCandidate> candidates =
            this.encryptionCandidates(List.of(registered), List.of(method), keys, symmetricKey);
        if (candidates.isEmpty() && usesSymmetricKey(registered) && symmetricKey.get() == null) {
          throw new KeySelectionException("The %s must be encrypted with %s, and there is no symmetric key %s"
              .formatted(requirements.label(), registered, symmetricKey.describe()));
        }
        return candidates.stream()
            .findFirst()
            .orElseThrow(() -> new KeySelectionException(("No key of the peer can be used to encrypt the %s with %s "
                + "and %s, which the peer has registered").formatted(requirements.label(), registered, method)));
      }
      if (method != null
          && (requirements.supportedAlgorithms() == null || requirements.supportedAlgorithms().contains(registered))
          && (requirements.supportedMethods() == null || requirements.supportedMethods().contains(method))) {
        final List<EncryptionCandidate> preferred =
            this.encryptionCandidates(List.of(registered), List.of(method), keys, symmetricKey);
        if (!preferred.isEmpty()) {
          return preferred.getFirst();
        }
      }
      log.debug("The registered {} cannot be used to encrypt the {}, choosing another algorithm", registered,
          requirements.label());
    }
    final List<JWEAlgorithm> algorithms = requirements.supportedAlgorithms() != null
        ? requirements.supportedAlgorithms()
        : SUPPORTED_ENCRYPTION_ALGORITHMS;
    final List<EncryptionMethod> methods = requirements.supportedMethods() != null
        ? requirements.supportedMethods()
        : SUPPORTED_ENCRYPTION_METHODS;
    final List<EncryptionCandidate> candidates = this.encryptionCandidates(algorithms, methods, keys, symmetricKey);
    if (candidates.isEmpty()) {
      throw new KeySelectionException("No key of the peer can be used to encrypt the %s with any of %s and %s"
          .formatted(requirements.label(), algorithms, methods));
    }
    final EncryptionCandidate selected = this.encryptionSelector.select(candidates, requirements);
    if (!candidates.contains(selected)) {
      throw new KeySelectionException("The selected %s and %s are not one of the candidates for the %s"
          .formatted(selected.algorithm(), selected.method(), requirements.label()));
    }
    return selected;
  }

  /**
   * Gives the candidates for encryption with the given algorithms and methods, in their order. For one algorithm and
   * method, the peer's keys whose {@code alg} is the algorithm come first, then the keys with {@code use}
   * {@code enc}, and then the rest, each group in the order of the JWK Set.
   *
   * @param algorithms the algorithms
   * @param methods the encryption methods
   * @param keys the peer's keys
   * @param symmetricKey the source of the symmetric key
   * @return the candidates, which may be empty
   */
  private @NonNull List<EncryptionCandidate> encryptionCandidates(final @NonNull List<JWEAlgorithm> algorithms,
      final @NonNull List<EncryptionMethod> methods, final @NonNull List<JWK> keys,
      final @NonNull SymmetricKeySource symmetricKey) {
    final List<EncryptionCandidate> candidates = new ArrayList<>();
    for (final JWEAlgorithm algorithm : algorithms) {
      if (!SUPPORTED_ENCRYPTION_ALGORITHMS.contains(algorithm)) {
        continue;
      }
      final List<JWK> fitting = usesSymmetricKey(algorithm)
          ? List.of()
          : keys.stream()
              .filter(k -> fitsPeerKey(algorithm, k))
              .sorted(Comparator.comparingInt(k -> keyRank(algorithm, k)))
              .toList();
      for (final EncryptionMethod method : methods) {
        if (!SUPPORTED_ENCRYPTION_METHODS.contains(method)) {
          continue;
        }
        if (usesSymmetricKey(algorithm)) {
          final SymmetricKey key = symmetricKey.get();
          if (key != null && key.supports(algorithm, method)) {
            candidates.add(new EncryptionCandidate(algorithm, method, null, key));
          }
        }
        else {
          fitting.forEach(k -> candidates.add(new EncryptionCandidate(algorithm, method, k, null)));
        }
      }
    }
    return candidates;
  }

  /**
   * Gives the key ID of a credential, as in the published JWK Set.
   *
   * @param credential the credential
   * @return the key ID, or {@code null} if it has none
   */
  private @Nullable String keyId(final @NonNull PkiCredential credential) {
    return credential.transform(this.jwkFunction).getKeyID();
  }

  /**
   * Tells whether the JWK of a credential allows signing, meaning that its {@code use} is {@code sig} or not set, and
   * that its {@code key_ops} holds {@code sign} or is not set.
   *
   * @param credential the credential
   * @return whether the credential may sign
   */
  private boolean jwkAllowsSigning(final @NonNull PkiCredential credential) {
    final JWK jwk = credential.transform(this.jwkFunction);
    return (jwk.getKeyUse() == null || KeyUse.SIGNATURE.equals(jwk.getKeyUse()))
        && (jwk.getKeyOperations() == null || jwk.getKeyOperations().contains(KeyOperation.SIGN));
  }

  /**
   * Tells whether a peer's key can be used with an encryption algorithm. Its key type must fit the algorithm, its
   * {@code use} must be {@code enc} or not set, its {@code key_ops}, if set, must allow the operation, and its
   * {@code alg}, if set, must be the algorithm.
   *
   * @param algorithm the algorithm
   * @param key the key
   * @return whether the key can be used
   */
  private static boolean fitsPeerKey(final @NonNull JWEAlgorithm algorithm, final @NonNull JWK key) {
    final Set<KeyOperation> operations;
    if (JWEAlgorithm.Family.RSA.contains(algorithm) && key instanceof RSAKey) {
      operations = Set.of(KeyOperation.WRAP_KEY, KeyOperation.ENCRYPT);
    }
    else if (JWEAlgorithm.Family.ECDH_ES.contains(algorithm) && key instanceof final ECKey ecKey
        && ECDHEncrypter.SUPPORTED_ELLIPTIC_CURVES.contains(ecKey.getCurve())) {
      operations = Set.of(KeyOperation.DERIVE_KEY, KeyOperation.DERIVE_BITS);
    }
    else {
      return false;
    }
    return (key.getKeyUse() == null || KeyUse.ENCRYPTION.equals(key.getKeyUse()))
        && (key.getKeyOperations() == null || !Collections.disjoint(key.getKeyOperations(), operations))
        && (key.getAlgorithm() == null || key.getAlgorithm().getName().equals(algorithm.getName()));
  }

  /**
   * Gives the rank of a fitting peer key, where a lower rank comes first. A key whose {@code alg} is the algorithm
   * comes first, then a key with {@code use} {@code enc}, then the rest.
   *
   * @param algorithm the algorithm
   * @param key the key
   * @return the rank
   */
  private static int keyRank(final @NonNull JWEAlgorithm algorithm, final @NonNull JWK key) {
    if (key.getAlgorithm() != null && key.getAlgorithm().getName().equals(algorithm.getName())) {
      return 0;
    }
    return KeyUse.ENCRYPTION.equals(key.getKeyUse()) ? 1 : 2;
  }

  /**
   * Tells whether an encryption algorithm uses a symmetric key.
   *
   * @param algorithm the algorithm
   * @return whether it uses a symmetric key
   */
  private static boolean usesSymmetricKey(final @NonNull JWEAlgorithm algorithm) {
    return JWEAlgorithm.DIR.equals(algorithm) || JWEAlgorithm.Family.AES_KW.contains(algorithm);
  }

  /**
   * Tells whether the key type of a public key fits an encryption algorithm.
   *
   * @param algorithm the algorithm
   * @param publicKey the public key
   * @return whether it fits
   */
  private static boolean fitsKeyType(final @NonNull JWEAlgorithm algorithm, final @NonNull PublicKey publicKey) {
    return JWEAlgorithm.Family.RSA.contains(algorithm) && publicKey instanceof RSAPublicKey
        || JWEAlgorithm.Family.ECDH_ES.contains(algorithm) && publicKey instanceof ECPublicKey;
  }

  /**
   * Creates a signer for a credential. The private key is given as a {@link java.security.PrivateKey}, so that keys
   * on an HSM can be used.
   *
   * @param credential the credential
   * @return the signer
   * @throws JOSEException if the signer cannot be created
   */
  private static @NonNull JWSSigner createSigner(final @NonNull PkiCredential credential) throws JOSEException {
    if (credential.getPublicKey() instanceof final ECPublicKey ecPublicKey) {
      return new ECDSASigner(credential.getPrivateKey(), Curve.forECParameterSpec(ecPublicKey.getParams()));
    }
    return new RSASSASigner(credential.getPrivateKey());
  }

  /**
   * Creates an encrypter for a peer's key.
   *
   * @param key the key, an RSA or EC key
   * @return the encrypter
   * @throws JOSEException if the encrypter cannot be created
   */
  private static @NonNull JWEEncrypter createEncrypter(final @NonNull JWK key) throws JOSEException {
    if (key instanceof final ECKey ecKey) {
      return new ECDHEncrypter(ecKey);
    }
    return new RSAEncrypter(key.toRSAKey());
  }

  /**
   * Creates a decrypter for a credential. The private key is given as a {@link java.security.PrivateKey}, so that keys
   * on an HSM can be used.
   *
   * @param credential the credential
   * @return the decrypter
   * @throws JOSEException if the decrypter cannot be created
   */
  private static @NonNull JWEDecrypter createDecrypter(final @NonNull PkiCredential credential) throws JOSEException {
    if (credential.getPublicKey() instanceof final ECPublicKey ecPublicKey) {
      return new ECDHDecrypter(credential.getPrivateKey(), Set.of(),
          Curve.forECParameterSpec(ecPublicKey.getParams()));
    }
    return new RSADecrypter(credential.getPrivateKey());
  }


  /**
   * Gives the source of the symmetric key for an operation.
   *
   * @param applicationId the application's identifier, or {@code null}
   * @param peerId the peer's identifier, or {@code null}
   * @return the source, which gives no key when an identifier or the resolver is missing
   */
  private @NonNull SymmetricKeySource symmetricKeySource(final @Nullable String applicationId,
      final @Nullable String peerId) {
    return new SymmetricKeySource(this.symmetricKeyResolver, applicationId, peerId);
  }

  /**
   * The symmetric key of one operation. The resolver is called the first time the key is needed, and not again.
   */
  private static final class SymmetricKeySource {

    /** The resolver, or {@code null}. */
    private final SymmetricKeyResolver resolver;

    /** The application's identifier, or {@code null}. */
    private final String applicationId;

    /** The peer's identifier, or {@code null}. */
    private final String peerId;

    /** Whether the resolver has been called. */
    private boolean resolved;

    /** The key, or {@code null}. */
    private SymmetricKey key;

    /**
     * Constructor.
     *
     * @param resolver the resolver, or {@code null}
     * @param applicationId the application's identifier, or {@code null}
     * @param peerId the peer's identifier, or {@code null}
     */
    SymmetricKeySource(final @Nullable SymmetricKeyResolver resolver, final @Nullable String applicationId,
        final @Nullable String peerId) {
      this.resolver = resolver;
      this.applicationId = applicationId;
      this.peerId = peerId;
    }

    /**
     * Gives the key, calling the resolver the first time.
     *
     * @return the key, or {@code null} if there is none
     */
    @Nullable SymmetricKey get() {
      if (!this.resolved) {
        this.resolved = true;
        if (this.resolver != null && this.applicationId != null && this.peerId != null) {
          this.key = this.resolver.resolve(this.applicationId, this.peerId);
          log.trace("The symmetric key resolver {} a key for {}", this.key != null ? "gave" : "has no",
              this.describe());
        }
      }
      return this.key;
    }

    /**
     * Describes the key for messages.
     *
     * @return the description
     */
    @NonNull String describe() {
      return this.applicationId != null && this.peerId != null
          ? "for the application %s and the peer %s".formatted(this.applicationId, this.peerId)
          : "since no application and peer were given";
    }

  }

}
