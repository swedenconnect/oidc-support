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
package se.swedenconnect.oidc.rp.authn;

import com.nimbusds.jwt.JWTParser;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.pkce.CodeVerifier;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.connect.sdk.AuthenticationRequest;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.oidc.nimbus.claims.ParameterConstants;
import se.oidc.nimbus.signrequest.SignRequest;
import se.oidc.nimbus.usermessage.UserMessage;
import se.swedenconnect.oidc.nimbus.LibraryVersion;

import java.io.Serial;
import java.io.Serializable;
import java.net.URI;
import java.time.Instant;
import java.util.List;
import java.util.Objects;

/**
 * What the Relying Party saves, for example, in the session, between sending an authentication request and receiving
 * the response, so that it can check the response and the ID token, also that the ID token holds what was asked for.
 * <p>
 * It holds the complete authentication request, with all parameters, also when they were sent in a request object,
 * and the values that are not sent in the request: the OpenID Provider's issuer, the PKCE code verifier, and the time
 * the request was made.
 * </p>
 *
 * @author Martin Lindström
 */
public final class AuthenticationRequestState implements Serializable {

  @Serial
  private static final long serialVersionUID = LibraryVersion.SERIAL_VERSION_UID;

  /** The complete authentication request, encoded as a URI. */
  private final String request;

  /** The OpenID Provider's issuer. */
  private final Issuer issuer;

  /** The PKCE code verifier, or {@code null} if PKCE is not used. */
  private final CodeVerifier codeVerifier;

  /** The time the request was made. */
  private final Instant created;

  /**
   * Constructor.
   *
   * @param request the complete authentication request, with all parameters, also those sent in a request object
   * @param issuer the OpenID Provider's issuer
   * @param codeVerifier the PKCE code verifier, or {@code null} if PKCE is not used
   * @param created the time the request was made
   */
  public AuthenticationRequestState(final @NonNull AuthenticationRequest request, final @NonNull Issuer issuer,
      final @Nullable CodeVerifier codeVerifier, final @NonNull Instant created) {
    this.request = Objects.requireNonNull(request, "request must not be null").toURI().toString();
    this.issuer = Objects.requireNonNull(issuer, "issuer must not be null");
    this.codeVerifier = codeVerifier;
    this.created = Objects.requireNonNull(created, "created must not be null");
  }

  /**
   * Gives the complete authentication request, with all parameters, also those sent in a request object.
   *
   * @return the authentication request
   */
  public @NonNull AuthenticationRequest getAuthenticationRequest() {
    try {
      return AuthenticationRequest.parse(URI.create(this.request));
    }
    catch (final ParseException e) {
      throw new IllegalStateException("The saved authentication request cannot be read", e);
    }
  }

  /**
   * Gives the OpenID Provider's issuer.
   *
   * @return the issuer
   */
  public @NonNull Issuer getIssuer() {
    return this.issuer;
  }

  /**
   * Gives the PKCE code verifier, which is sent in the token request.
   *
   * @return the code verifier, or {@code null} if PKCE is not used
   */
  public @Nullable CodeVerifier getCodeVerifier() {
    return this.codeVerifier;
  }

  /**
   * Gives the time the request was made.
   *
   * @return the time
   */
  public @NonNull Instant getCreated() {
    return this.created;
  }

  /**
   * Gives the user message, {@code https://id.oidc.se/param/userMessage}, of the request.
   *
   * @return the user message, or {@code null} if none was sent
   */
  public @Nullable UserMessage getUserMessage() {
    final String value = this.getCustomParameter(ParameterConstants.USER_MESSAGE_PARAM_NAME);
    if (value == null) {
      return null;
    }
    try {
      return UserMessage.parse(JSONObjectUtils.parse(value));
    }
    catch (final ParseException e) {
      throw new IllegalStateException("The saved user message cannot be read", e);
    }
  }

  /**
   * Gives the sign request, {@code https://id.oidc.se/param/signRequest}, of the request, whether it was sent in a
   * request object or as a parameter.
   *
   * @return the sign request, or {@code null} if none was sent
   */
  public @Nullable SignRequest getSignRequest() {
    final String value = this.getCustomParameter(ParameterConstants.SIGN_REQUEST_PARAM_NAME);
    if (value == null) {
      return null;
    }
    try {
      return SignRequest.parse(value.startsWith("{")
          ? JSONObjectUtils.parse(value)
          : JSONObjectUtils.toJSONObject(JWTParser.parse(value).getJWTClaimsSet()));
    }
    catch (final ParseException | java.text.ParseException e) {
      throw new IllegalStateException("The saved sign request cannot be read", e);
    }
  }

  /**
   * Gives the single value of a custom parameter of the request.
   *
   * @param name the name of the parameter
   * @return the value, or {@code null} if the parameter was not sent
   */
  private @Nullable String getCustomParameter(final @NonNull String name) {
    final List<String> values = this.getAuthenticationRequest().getCustomParameter(name);
    return values == null || values.isEmpty() ? null : values.getFirst();
  }

}
