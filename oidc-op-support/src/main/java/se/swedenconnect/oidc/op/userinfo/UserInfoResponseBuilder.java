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
package se.swedenconnect.oidc.op.userinfo;

import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEObject;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.EncryptedJWT;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Audience;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.openid.connect.sdk.UserInfoSuccessResponse;
import com.nimbusds.openid.connect.sdk.claims.UserInfo;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientMetadata;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.swedenconnect.oidc.keys.AbstractKeysBuilder;
import se.swedenconnect.oidc.keys.ApplicationKeys;
import se.swedenconnect.oidc.keys.EncryptionRequirements;
import se.swedenconnect.oidc.keys.KeySelectionException;
import se.swedenconnect.oidc.keys.SigningRequirements;

import java.util.Map;
import java.util.Objects;

/**
 * Builder of user info responses, OpenID Connect Core 1.0, Section 5.3.2. The response is the user info as JSON when
 * the Relying Party has registered neither {@code userinfo_signed_response_alg} nor
 * {@code userinfo_encrypted_response_alg}. Otherwise, it is a JWT with the user info and the claims {@code iss} and
 * {@code aud}. It is signed with the registered signing algorithm, and encrypted with the registered encryption
 * algorithm and {@code userinfo_encrypted_response_enc} or {@code A128CBC-HS256}. When the Relying Party has
 * registered only encryption, the claims are encrypted without being signed.
 * <p>
 * The builder can be kept with the settings that are the same for all responses, and copied with
 * {@link #from(UserInfoResponseBuilder)} for each response.
 * </p>
 *
 * @author Martin Lindström
 */
public class UserInfoResponseBuilder extends AbstractKeysBuilder<UserInfoResponseBuilder> {

  /** The type of JWT, for log entries and messages. */
  private static final String LABEL = "user info response";

  /** The issuer. */
  private String issuer;

  /** The client ID of the Relying Party. */
  private String clientId;

  /** The Relying Party's metadata. */
  private OIDCClientMetadata clientMetadata;

  /** The Relying Party's public keys. */
  private JWKSet clientKeys;

  /** The user info. */
  private UserInfo userInfo;

  /**
   * Creates a builder with no settings.
   */
  public UserInfoResponseBuilder() {
  }

  /**
   * Creates a builder with the settings of another builder.
   *
   * @param other the other builder
   * @return a new builder
   */
  public static @NonNull UserInfoResponseBuilder from(final @NonNull UserInfoResponseBuilder other) {
    Objects.requireNonNull(other, "other must not be null");
    final UserInfoResponseBuilder builder = new UserInfoResponseBuilder();
    builder.copyKeys(other);
    builder.issuer = other.issuer;
    builder.clientId = other.clientId;
    builder.clientMetadata = other.clientMetadata;
    builder.clientKeys = other.clientKeys;
    builder.userInfo = other.userInfo;
    return builder;
  }

  /** {@inheritDoc} */
  @Override
  protected @NonNull UserInfoResponseBuilder self() {
    return this;
  }

  /**
   * Sets the issuer, the OpenID Provider's issuer identifier. It is required when the response is a JWT.
   *
   * @param issuer the issuer
   * @return this builder
   */
  public @NonNull UserInfoResponseBuilder issuer(final @Nullable String issuer) {
    this.issuer = issuer;
    return this;
  }

  /**
   * Sets the client ID of the Relying Party, which is the audience of the response. It is required when the response
   * is a JWT.
   *
   * @param clientId the client ID
   * @return this builder
   */
  public @NonNull UserInfoResponseBuilder clientId(final @Nullable String clientId) {
    this.clientId = clientId;
    return this;
  }

  /**
   * Sets the Relying Party's metadata, which tells whether the response is signed or encrypted. Without it, the
   * response is the user info as JSON.
   *
   * @param clientMetadata the metadata, or {@code null}
   * @return this builder
   */
  public @NonNull UserInfoResponseBuilder clientMetadata(final @Nullable OIDCClientMetadata clientMetadata) {
    this.clientMetadata = clientMetadata;
    return this;
  }

  /**
   * Sets the Relying Party's public keys, which are needed when it has registered encryption with its keys.
   *
   * @param clientKeys the keys, or {@code null}
   * @return this builder
   */
  public @NonNull UserInfoResponseBuilder clientKeys(final @Nullable JWKSet clientKeys) {
    this.clientKeys = clientKeys;
    return this;
  }

  /**
   * Sets the user info. It is required.
   *
   * @param userInfo the user info
   * @return this builder
   */
  public @NonNull UserInfoResponseBuilder userInfo(final @Nullable UserInfo userInfo) {
    this.userInfo = userInfo;
    return this;
  }

  /**
   * Builds the user info response.
   *
   * @return the response
   * @throws IllegalStateException if the user info is missing, or the response is a JWT and the keys, the issuer, or
   *     the client ID are missing, or the keys are given in more than one way
   * @throws IllegalArgumentException if the user info cannot be written as JWT claims
   * @throws KeySelectionException if no algorithm and key fit what the Relying Party has registered
   * @throws JOSEException if the signing or the encryption fails
   */
  public @NonNull UserInfoSuccessResponse build()
      throws IllegalStateException, IllegalArgumentException, KeySelectionException, JOSEException {
    if (this.userInfo == null) {
      throw new IllegalStateException("userInfo is required for the user info response");
    }
    final JWSAlgorithm signing = this.clientMetadata != null ? this.clientMetadata.getUserInfoJWSAlg() : null;
    final JWEAlgorithm encryption = this.clientMetadata != null ? this.clientMetadata.getUserInfoJWEAlg() : null;
    if (signing == null && encryption == null) {
      return new UserInfoSuccessResponse(this.userInfo);
    }
    final ApplicationKeys keys = this.requireApplicationKeys(LABEL);
    if (this.issuer == null || this.clientId == null) {
      throw new IllegalStateException("issuer and clientId are required for a signed or encrypted user info response");
    }
    final Map<String, Object> peerMetadata = this.clientMetadata.toJSONObject();
    final JWTClaimsSet claims = this.claims();

    final SignedJWT signed = signing != null
        ? keys.sign(claims, null, new SigningRequirements(LABEL, signing, true, null, null, peerMetadata,
            this.issuer, this.clientId))
        : null;
    if (encryption == null) {
      return new UserInfoSuccessResponse(signed);
    }
    final EncryptionRequirements requirements = new EncryptionRequirements(LABEL, encryption,
        this.clientMetadata.getUserInfoJWEEnc(), true, null, null, EncryptionMethod.A128CBC_HS256, peerMetadata,
        this.issuer, this.clientId);
    final JWKSet peerKeys = peerKeysForEncryption(encryption, this.clientKeys, LABEL);
    if (signed == null) {
      return new UserInfoSuccessResponse(keys.encrypt(claims, requirements, peerKeys));
    }
    final JWEObject jwe = keys.encrypt(signed, requirements, peerKeys);
    try {
      return new UserInfoSuccessResponse(EncryptedJWT.parse(jwe.serialize()));
    }
    catch (final java.text.ParseException e) {
      throw new IllegalStateException("The encrypted user info response cannot be read back", e);
    }
  }

  /**
   * Gives the claims of a response that is a JWT, the user info with {@code iss} and {@code aud}.
   *
   * @return the claims
   * @throws IllegalArgumentException if the user info cannot be written as JWT claims
   */
  private @NonNull JWTClaimsSet claims() throws IllegalArgumentException {
    final UserInfo copy = new UserInfo(this.userInfo.toJSONObject());
    copy.setIssuer(new Issuer(this.issuer));
    copy.setAudience(new Audience(this.clientId));
    try {
      return copy.toJWTClaimsSet();
    }
    catch (final ParseException e) {
      throw new IllegalArgumentException("The user info cannot be written as JWT claims: " + e.getMessage(), e);
    }
  }

}
