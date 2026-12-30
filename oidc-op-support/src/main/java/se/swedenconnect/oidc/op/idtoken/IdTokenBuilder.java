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
package se.swedenconnect.oidc.op.idtoken;

import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEObject;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.EncryptedJWT;
import com.nimbusds.jwt.JWT;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Audience;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.oauth2.sdk.token.AccessToken;
import com.nimbusds.openid.connect.sdk.Nonce;
import com.nimbusds.openid.connect.sdk.claims.ACR;
import com.nimbusds.openid.connect.sdk.claims.AMR;
import com.nimbusds.openid.connect.sdk.claims.AccessTokenHash;
import com.nimbusds.openid.connect.sdk.claims.IDTokenClaimsSet;
import com.nimbusds.openid.connect.sdk.claims.SessionID;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientMetadata;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidc.core.ClockSettings;
import se.swedenconnect.oidc.keys.AbstractKeysBuilder;
import se.swedenconnect.oidc.keys.ApplicationKeys;
import se.swedenconnect.oidc.keys.EncryptionRequirements;
import se.swedenconnect.oidc.keys.KeySelectionException;
import se.swedenconnect.oidc.keys.SigningRequirements;

import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Builder of ID tokens, OpenID Connect Core 1.0, Section 2. The token gets the claims {@code iss}, {@code sub},
 * {@code aud}, {@code exp}, and {@code iat}, and the claims that are set, for example, {@code nonce} and
 * {@code auth_time}. When an access token is given, {@code at_hash} is computed with the hash of the signing
 * algorithm.
 * <p>
 * The token is signed with the algorithm the Relying Party has registered in {@code id_token_signed_response_alg},
 * or with {@code RS256} if it has registered none. It is encrypted when the Relying Party has registered
 * {@code id_token_encrypted_response_alg}, with {@code id_token_encrypted_response_enc} or {@code A128CBC-HS256}, to
 * the Relying Party's keys, which the application gives, or with the symmetric key for the client.
 * </p>
 * <p>
 * The builder can be kept with the settings that are the same for all tokens, and copied with
 * {@link #from(IdTokenBuilder)} for each token.
 * </p>
 *
 * @author Martin Lindström
 */
public class IdTokenBuilder extends AbstractKeysBuilder<IdTokenBuilder> {

  /** The default lifetime of an ID token, 5 minutes. */
  public static final Duration DEFAULT_LIFETIME = Duration.ofMinutes(5);

  /** The type of JWT, for log entries and messages. */
  private static final String LABEL = "id_token";

  /** The claims that are set with the named methods of the builder. */
  private static final Set<String> DEFINED_CLAIMS = Set.of(
      "iss", "sub", "aud", "exp", "iat", "nonce", "auth_time", "acr", "amr", "sid", "at_hash");

  /** The issuer. */
  private String issuer;

  /** The client ID of the Relying Party. */
  private String clientId;

  /** The Relying Party's metadata. */
  private OIDCClientMetadata clientMetadata;

  /** The Relying Party's public keys. */
  private JWKSet clientKeys;

  /** The lifetime of the token. */
  private Duration lifetime;

  /** The clock settings. */
  private ClockSettings clockSettings;

  /** The subject. */
  private String subject;

  /** The nonce. */
  private Nonce nonce;

  /** The time of the authentication. */
  private Instant authTime;

  /** The authentication context class reference. */
  private String acr;

  /** The authentication method references. */
  private List<String> amr;

  /** The session ID. */
  private String sessionId;

  /** The access token for {@code at_hash}. */
  private AccessToken accessToken;

  /** Other claims, in the order they were added. */
  private final Map<String, Object> claims = new LinkedHashMap<>();

  /**
   * Creates a builder with no settings.
   */
  public IdTokenBuilder() {
  }

  /**
   * Creates a builder with the settings of another builder.
   *
   * @param other the other builder
   * @return a new builder
   */
  public static @NonNull IdTokenBuilder from(final @NonNull IdTokenBuilder other) {
    Objects.requireNonNull(other, "other must not be null");
    final IdTokenBuilder builder = new IdTokenBuilder();
    builder.copyKeys(other);
    builder.issuer = other.issuer;
    builder.clientId = other.clientId;
    builder.clientMetadata = other.clientMetadata;
    builder.clientKeys = other.clientKeys;
    builder.lifetime = other.lifetime;
    builder.clockSettings = other.clockSettings;
    builder.subject = other.subject;
    builder.nonce = other.nonce;
    builder.authTime = other.authTime;
    builder.acr = other.acr;
    builder.amr = other.amr;
    builder.sessionId = other.sessionId;
    builder.accessToken = other.accessToken;
    builder.claims.putAll(other.claims);
    return builder;
  }

  /** {@inheritDoc} */
  @Override
  protected @NonNull IdTokenBuilder self() {
    return this;
  }

  /**
   * Sets the issuer, the OpenID Provider's issuer identifier. It is required.
   *
   * @param issuer the issuer
   * @return this builder
   */
  public @NonNull IdTokenBuilder issuer(final @Nullable String issuer) {
    this.issuer = issuer;
    return this;
  }

  /**
   * Sets the client ID of the Relying Party, which is the audience of the token. It is required.
   *
   * @param clientId the client ID
   * @return this builder
   */
  public @NonNull IdTokenBuilder clientId(final @Nullable String clientId) {
    this.clientId = clientId;
    return this;
  }

  /**
   * Sets the Relying Party's metadata, from which the signing and encryption algorithms are taken. Without it, the
   * token is signed with {@code RS256} and not encrypted.
   *
   * @param clientMetadata the metadata, or {@code null}
   * @return this builder
   */
  public @NonNull IdTokenBuilder clientMetadata(final @Nullable OIDCClientMetadata clientMetadata) {
    this.clientMetadata = clientMetadata;
    return this;
  }

  /**
   * Sets the Relying Party's public keys, which are needed when it has registered encryption with its keys.
   *
   * @param clientKeys the keys, or {@code null}
   * @return this builder
   */
  public @NonNull IdTokenBuilder clientKeys(final @Nullable JWKSet clientKeys) {
    this.clientKeys = clientKeys;
    return this;
  }

  /**
   * Sets the lifetime of the token.
   *
   * @param lifetime the lifetime, or {@code null} for {@link #DEFAULT_LIFETIME}
   * @return this builder
   * @throws IllegalArgumentException if the lifetime is zero or negative
   */
  public @NonNull IdTokenBuilder lifetime(final @Nullable Duration lifetime) throws IllegalArgumentException {
    if (lifetime != null && (lifetime.isZero() || lifetime.isNegative())) {
      throw new IllegalArgumentException("The lifetime must be positive");
    }
    this.lifetime = lifetime;
    return this;
  }

  /**
   * Sets the clock settings, whose clock gives {@code iat}.
   *
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   * @return this builder
   */
  public @NonNull IdTokenBuilder clockSettings(final @Nullable ClockSettings clockSettings) {
    this.clockSettings = clockSettings;
    return this;
  }

  /**
   * Sets the subject. It is required.
   *
   * @param subject the subject
   * @return this builder
   */
  public @NonNull IdTokenBuilder subject(final @Nullable String subject) {
    this.subject = subject;
    return this;
  }

  /**
   * Sets the {@code nonce}, which must be set when the authentication request had one.
   *
   * @param nonce the nonce, or {@code null}
   * @return this builder
   */
  public @NonNull IdTokenBuilder nonce(final @Nullable Nonce nonce) {
    this.nonce = nonce;
    return this;
  }

  /**
   * Sets {@code auth_time}, the time of the authentication.
   *
   * @param authTime the time, or {@code null}
   * @return this builder
   */
  public @NonNull IdTokenBuilder authTime(final @Nullable Instant authTime) {
    this.authTime = authTime;
    return this;
  }

  /**
   * Sets {@code acr}, the authentication context class reference.
   *
   * @param acr the reference, or {@code null}
   * @return this builder
   */
  public @NonNull IdTokenBuilder acr(final @Nullable String acr) {
    this.acr = acr;
    return this;
  }

  /**
   * Sets {@code amr}, the authentication method references.
   *
   * @param amr the references, or {@code null}
   * @return this builder
   */
  public @NonNull IdTokenBuilder amr(final @Nullable List<String> amr) {
    this.amr = amr != null ? List.copyOf(amr) : null;
    return this;
  }

  /**
   * Sets {@code amr}, the authentication method references, from its values.
   *
   * @param amr the references, or {@code null}
   * @return this builder
   */
  public @NonNull IdTokenBuilder amr(final @NonNull String @Nullable ... amr) {
    return this.amr(amr != null ? Arrays.asList(amr) : null);
  }

  /**
   * Sets {@code sid}, the session ID.
   *
   * @param sessionId the session ID, or {@code null}
   * @return this builder
   */
  public @NonNull IdTokenBuilder sessionId(final @Nullable String sessionId) {
    this.sessionId = sessionId;
    return this;
  }

  /**
   * Sets the access token that is issued with the ID token, from which {@code at_hash} is computed.
   *
   * @param accessToken the access token, or {@code null}
   * @return this builder
   */
  public @NonNull IdTokenBuilder accessToken(final @Nullable AccessToken accessToken) {
    this.accessToken = accessToken;
    return this;
  }

  /**
   * Sets a claim that has no method of its own, for example, a claim about the user. The value is a string, a
   * number, a boolean, a list, or a map, and lists and maps hold such values.
   *
   * @param name the name of the claim
   * @param value the value, or {@code null} to remove the claim
   * @return this builder
   * @throws IllegalArgumentException if the claim is set with a method of its own, or the value is of another type
   */
  public @NonNull IdTokenBuilder claim(final @NonNull String name, final @Nullable Object value)
      throws IllegalArgumentException {
    Objects.requireNonNull(name, "name must not be null");
    if (DEFINED_CLAIMS.contains(name)) {
      throw new IllegalArgumentException("The claim %s is set with a method of its own".formatted(name));
    }
    if (!isJsonValue(value)) {
      throw new IllegalArgumentException("The value of the claim %s must be a string, a number, a boolean, a list, "
          .formatted(name) + "or a map, and lists and maps must hold such values");
    }
    if (value == null) {
      this.claims.remove(name);
    }
    else {
      this.claims.put(name, value);
    }
    return this;
  }

  /**
   * Builds the ID token. It is signed, and encrypted if the Relying Party has registered encryption.
   *
   * @return the ID token, a signed JWT or an encrypted JWT that holds the signed JWT
   * @throws IllegalStateException if the keys, the issuer, the client ID, or the subject are missing, or the keys are
   *     given in more than one way
   * @throws IllegalArgumentException if a claim is not valid in an ID token
   * @throws KeySelectionException if no algorithm and key fit what the Relying Party has registered
   * @throws JOSEException if the signing or the encryption fails
   */
  public @NonNull JWT build()
      throws IllegalStateException, IllegalArgumentException, KeySelectionException, JOSEException {
    final ApplicationKeys keys = this.requireApplicationKeys(LABEL);
    final String iss = require(this.issuer, "issuer");
    final String aud = require(this.clientId, "clientId");
    final String sub = require(this.subject, "subject");
    final Map<String, Object> peerMetadata = this.clientMetadata != null ? this.clientMetadata.toJSONObject() : null;

    final JWSAlgorithm registered = this.clientMetadata != null ? this.clientMetadata.getIDTokenJWSAlg() : null;
    final SigningRequirements signing = new SigningRequirements(LABEL, registered, registered != null, null,
        JWSAlgorithm.RS256, peerMetadata, iss, aud);
    final Instant now = (this.clockSettings != null ? this.clockSettings : ClockSettings.defaults()).clock().instant();
    final Instant exp = now.plus(this.lifetime != null ? this.lifetime : DEFAULT_LIFETIME);
    final SignedJWT signed = keys.sign(algorithm -> this.claims(iss, sub, aud, now, exp, algorithm), null, signing);

    final JWEAlgorithm encryption = this.clientMetadata != null ? this.clientMetadata.getIDTokenJWEAlg() : null;
    if (encryption == null) {
      return signed;
    }
    final EncryptionRequirements requirements = new EncryptionRequirements(LABEL, encryption,
        this.clientMetadata.getIDTokenJWEEnc(), true, null, null, EncryptionMethod.A128CBC_HS256, peerMetadata, iss,
        aud);
    final JWEObject jwe =
        keys.encrypt(signed, requirements, peerKeysForEncryption(encryption, this.clientKeys, LABEL));
    try {
      return EncryptedJWT.parse(jwe.serialize());
    }
    catch (final java.text.ParseException e) {
      throw new IllegalStateException("The encrypted ID token cannot be read back", e);
    }
  }

  /**
   * Makes the claims of the token for a signing algorithm.
   *
   * @param iss the issuer
   * @param sub the subject
   * @param aud the audience
   * @param now the issue time
   * @param exp the expiration time
   * @param algorithm the signing algorithm
   * @return the claims
   * @throws IllegalArgumentException if a claim is not valid in an ID token
   */
  private @NonNull JWTClaimsSet claims(final @NonNull String iss, final @NonNull String sub,
      final @NonNull String aud, final @NonNull Instant now, final @NonNull Instant exp,
      final @NonNull JWSAlgorithm algorithm) throws IllegalArgumentException {
    final IDTokenClaimsSet claimsSet = new IDTokenClaimsSet(new Issuer(iss), new Subject(sub),
        List.of(new Audience(aud)), Date.from(exp), Date.from(now));
    claimsSet.setNonce(this.nonce);
    claimsSet.setAuthenticationTime(this.authTime != null ? Date.from(this.authTime) : null);
    claimsSet.setACR(this.acr != null ? new ACR(this.acr) : null);
    claimsSet.setAMR(this.amr != null ? this.amr.stream().map(AMR::new).toList() : null);
    claimsSet.setSessionID(this.sessionId != null ? new SessionID(this.sessionId) : null);
    if (this.accessToken != null) {
      claimsSet.setAccessTokenHash(AccessTokenHash.compute(this.accessToken, algorithm, null));
    }
    this.claims.forEach(claimsSet::setClaim);
    try {
      return claimsSet.toJWTClaimsSet();
    }
    catch (final ParseException e) {
      throw new IllegalArgumentException("The claims of the ID token are not valid: " + e.getMessage(), e);
    }
  }

  /**
   * Checks that a required setting is given.
   *
   * @param value the value
   * @param name the name of the setting
   * @return the value
   * @throws IllegalStateException if the value is missing
   */
  private static @NonNull String require(final @Nullable String value, final @NonNull String name)
      throws IllegalStateException {
    if (value == null) {
      throw new IllegalStateException(name + " is required for the ID token");
    }
    return value;
  }

}
