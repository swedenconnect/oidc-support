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

import com.nimbusds.oauth2.sdk.AuthorizationCode;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.ResponseMode;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.State;
import com.nimbusds.openid.connect.sdk.AuthenticationErrorResponse;
import com.nimbusds.openid.connect.sdk.AuthenticationRequest;
import com.nimbusds.openid.connect.sdk.AuthenticationResponse;
import com.nimbusds.openid.connect.sdk.AuthenticationResponseParser;
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.swedenconnect.oidc.rp.RpErrorCodes;

import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Function;

/**
 * The standard {@link AuthenticationResponseProcessor}.
 * <p>
 * The processor checks that the response arrived in the requested response mode, that its {@code state} matches the
 * saved request, and the {@code iss} parameter of RFC 9207. When {@code iss} is present, it must equal the issuer of
 * the saved request. When it is missing, the response is rejected if the OpenID Provider's
 * metadata has {@code authorization_response_iss_parameter_supported}, or if {@link #setRequireIssuer(boolean)} is
 * set. These checks are also made for an error response before it is reported.
 * </p>
 * <p>
 * The OpenID Provider's metadata is given by a function from the issuer, so that it can come from configuration, from
 * OpenID Connect Discovery 1.0, or from OpenID Federation. It is only asked for when the response has no {@code iss}.
 * </p>
 *
 * @author Martin Lindström
 */
public class DefaultAuthenticationResponseProcessor implements AuthenticationResponseProcessor {

  /** The logger. */
  private static final Logger log = LoggerFactory.getLogger(DefaultAuthenticationResponseProcessor.class);

  /** Gives the metadata of the OpenID Provider with an issuer. */
  private final Function<Issuer, @Nullable OIDCProviderMetadata> providerMetadata;

  /** Whether every response must have {@code iss}. */
  private boolean requireIssuer;

  /**
   * Constructor.
   *
   * @param providerMetadata the function that gives the metadata of the OpenID Provider with an issuer, or
   *     {@code null} if the OpenID Provider is not known
   */
  public DefaultAuthenticationResponseProcessor(
      final @NonNull Function<Issuer, @Nullable OIDCProviderMetadata> providerMetadata) {
    this.providerMetadata = Objects.requireNonNull(providerMetadata, "providerMetadata must not be null");
  }

  /**
   * Sets whether every response must have the {@code iss} parameter of RFC 9207, also from OpenID Providers whose
   * metadata does not show support for it. The default is {@code false}, where {@code iss} is required only when the
   * metadata has {@code authorization_response_iss_parameter_supported}.
   *
   * @param requireIssuer whether every response must have {@code iss}
   */
  public void setRequireIssuer(final boolean requireIssuer) {
    this.requireIssuer = requireIssuer;
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull AuthorizationCode process(final @NonNull AuthenticationResponseParameters response,
      final @NonNull AuthenticationRequestState state)
      throws AuthenticationErrorResponseException, AuthenticationResponseException, IllegalArgumentException {
    Objects.requireNonNull(response, "response must not be null");
    Objects.requireNonNull(state, "state must not be null");
    final AuthenticationRequest request = state.getAuthenticationRequest();
    final Issuer issuer = state.getIssuer();
    final State expectedState = request.getState();
    if (expectedState == null) {
      throw new IllegalArgumentException("The saved request to %s has no state".formatted(issuer));
    }
    log.debug("Processing the authentication response for state {} from {}", expectedState, issuer);
    try {
      final AuthenticationResponse parsed = this.parse(request, response);
      this.checkState(parsed, expectedState);
      this.checkIssuer(parsed, issuer);
      if (parsed instanceof final AuthenticationErrorResponse error) {
        log.debug("The authentication response for state {} from {} is the error {}", expectedState, issuer,
            error.getErrorObject().getCode());
        throw new AuthenticationErrorResponseException(error.getErrorObject());
      }
      final AuthorizationCode code = parsed.toSuccessResponse().getAuthorizationCode();
      if (code == null) {
        throw new AuthenticationResponseException(RpErrorCodes.MISSING_CODE,
            "The authentication response has no authorization code");
      }
      log.debug("The authentication response for state {} from {} has an authorization code", expectedState, issuer);
      return code;
    }
    catch (final AuthenticationResponseException e) {
      log.info("The authentication response for state {} from {} is rejected: {}", expectedState, issuer,
          e.getMessage());
      throw e;
    }
  }

  /**
   * Checks the response mode and parses the response.
   *
   * @param request the saved request
   * @param response the received response
   * @return the parsed response
   * @throws AuthenticationResponseException if the response mode is not the requested one, or the response cannot be
   *     parsed
   */
  private @NonNull AuthenticationResponse parse(final @NonNull AuthenticationRequest request,
      final @NonNull AuthenticationResponseParameters response) throws AuthenticationResponseException {
    final ResponseMode requested = request.getResponseMode();
    final String expected = requested != null ? requested.getValue() : ResponseMode.QUERY.getValue();
    if (!expected.equals(response.getResponseMode().getValue())) {
      throw new AuthenticationResponseException(RpErrorCodes.RESPONSE_MODE_MISMATCH,
          "The response arrived as %s, but %s was requested".formatted(response.getResponseMode().getValue(),
              expected));
    }
    for (final Map.Entry<String, List<String>> parameter : response.getParameters().entrySet()) {
      if (parameter.getValue().size() != 1) {
        throw new AuthenticationResponseException(RpErrorCodes.INVALID_AUTHENTICATION_RESPONSE,
            "The parameter %s does not have exactly one value".formatted(parameter.getKey()));
      }
    }
    try {
      return AuthenticationResponseParser.parse(request.getRedirectionURI(), response.getParameters());
    }
    catch (final ParseException e) {
      throw new AuthenticationResponseException(RpErrorCodes.INVALID_AUTHENTICATION_RESPONSE,
          "The authentication response cannot be parsed: " + e.getMessage(), e);
    }
  }

  /**
   * Checks that the {@code state} of the response matches the saved request.
   *
   * @param response the parsed response
   * @param expected the {@code state} of the saved request
   * @throws AuthenticationResponseException if the {@code state} is missing or does not match
   */
  private void checkState(final @NonNull AuthenticationResponse response, final @NonNull State expected)
      throws AuthenticationResponseException {
    if (response.getState() == null) {
      throw new AuthenticationResponseException(RpErrorCodes.STATE_MISMATCH,
          "The authentication response has no state");
    }
    if (!expected.equals(response.getState())) {
      throw new AuthenticationResponseException(RpErrorCodes.STATE_MISMATCH,
          "The state of the authentication response does not match the saved request");
    }
  }

  /**
   * Checks the {@code iss} parameter of RFC 9207, Section 2.4.
   *
   * @param response the parsed response
   * @param issuer the issuer of the saved request
   * @throws AuthenticationResponseException if {@code iss} does not match, or is missing when it is required
   */
  private void checkIssuer(final @NonNull AuthenticationResponse response, final @NonNull Issuer issuer)
      throws AuthenticationResponseException {
    final Issuer received = response.getIssuer();
    if (received != null) {
      if (!issuer.equals(received)) {
        throw new AuthenticationResponseException(RpErrorCodes.ISSUER_MISMATCH,
            "The iss of the authentication response is %s, but the request was sent to %s".formatted(received,
                issuer));
      }
      return;
    }
    if (this.requireIssuer) {
      throw new AuthenticationResponseException(RpErrorCodes.MISSING_ISSUER,
          "The authentication response has no iss, which is required");
    }
    final OIDCProviderMetadata metadata = this.providerMetadata.apply(issuer);
    if (metadata == null) {
      throw new AuthenticationResponseException(RpErrorCodes.UNKNOWN_PROVIDER,
          "No metadata is found for %s".formatted(issuer));
    }
    if (metadata.supportsAuthorizationResponseIssuerParam()) {
      throw new AuthenticationResponseException(RpErrorCodes.MISSING_ISSUER,
          "The authentication response has no iss, which %s supports".formatted(issuer));
    }
  }

}
