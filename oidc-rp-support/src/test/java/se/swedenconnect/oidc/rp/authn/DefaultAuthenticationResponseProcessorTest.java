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
import com.nimbusds.oauth2.sdk.ResponseType;
import com.nimbusds.oauth2.sdk.Scope;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.State;
import com.nimbusds.openid.connect.sdk.AuthenticationRequest;
import com.nimbusds.openid.connect.sdk.Nonce;
import com.nimbusds.openid.connect.sdk.SubjectType;
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidc.rp.RpErrorCodes;
import se.swedenconnect.oidc.rp.authn.AuthenticationResponseParameters.ResponseMode;

import java.net.URI;
import java.time.Instant;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link DefaultAuthenticationResponseProcessor}.
 *
 * @author Martin Lindström
 */
class DefaultAuthenticationResponseProcessorTest {

  /** The OpenID Provider's issuer. */
  private static final Issuer ISSUER = new Issuer("https://op.example.com");

  /** The {@code state} of the saved request. */
  private static final State STATE = new State("the-state");

  /** The authorization code of a successful response. */
  private static final String CODE = "the-code";

  @Test
  void successfulResponseGivesTheCode() throws Exception {
    final AuthorizationCode code = processor(metadata(false)).process(
        response(ResponseMode.QUERY, "code", CODE, "state", STATE.getValue()), saved(null));
    assertThat(code.getValue()).isEqualTo(CODE);
  }

  @Test
  void requestedResponseModesAreAccepted() throws Exception {
    final DefaultAuthenticationResponseProcessor processor = processor(metadata(false));
    assertThat(processor.process(response(ResponseMode.FORM_POST, "code", CODE, "state", STATE.getValue()),
        saved(com.nimbusds.oauth2.sdk.ResponseMode.FORM_POST)).getValue()).isEqualTo(CODE);
    assertThat(processor.process(response(ResponseMode.FRAGMENT, "code", CODE, "state", STATE.getValue()),
        saved(com.nimbusds.oauth2.sdk.ResponseMode.FRAGMENT)).getValue()).isEqualTo(CODE);
    assertThat(processor.process(response(ResponseMode.QUERY, "code", CODE, "state", STATE.getValue()),
        saved(com.nimbusds.oauth2.sdk.ResponseMode.QUERY)).getValue()).isEqualTo(CODE);
  }

  @Test
  void otherResponseModeIsRejected() {
    final DefaultAuthenticationResponseProcessor processor = processor(metadata(false));
    assertFailure(() -> processor.process(response(ResponseMode.FORM_POST, "code", CODE, "state", STATE.getValue()),
        saved(null)), RpErrorCodes.RESPONSE_MODE_MISMATCH);
    assertFailure(() -> processor.process(response(ResponseMode.QUERY, "code", CODE, "state", STATE.getValue()),
        saved(com.nimbusds.oauth2.sdk.ResponseMode.FORM_POST)), RpErrorCodes.RESPONSE_MODE_MISMATCH);
  }

  @Test
  void errorResponseFromTheProvider() {
    assertThatThrownBy(() -> processor(metadata(false)).process(response(ResponseMode.QUERY,
        "error", "access_denied", "error_description", "The user cancelled", "state", STATE.getValue()), saved(null)))
        .isInstanceOfSatisfying(AuthenticationErrorResponseException.class, e -> {
          assertThat(e.getErrorCode()).isEqualTo(RpErrorCodes.OP_ERROR_RESPONSE);
          assertThat(e.getError().getCode()).isEqualTo("access_denied");
          assertThat(e.getError().getDescription()).isEqualTo("The user cancelled");
          assertThat(e.getMessage()).contains("access_denied").contains("The user cancelled");
        });
    assertThatThrownBy(() -> processor(metadata(false)).process(response(ResponseMode.QUERY,
        "error", "login_required", "state", STATE.getValue()), saved(null)))
        .isInstanceOfSatisfying(AuthenticationErrorResponseException.class,
            e -> assertThat(e.getMessage()).isEqualTo("The OpenID Provider responded with the error login_required"));
  }

  @Test
  void errorResponseIsCheckedBeforeItIsReported() {
    final DefaultAuthenticationResponseProcessor processor = processor(metadata(false));
    assertFailure(() -> processor.process(response(ResponseMode.QUERY, "error", "access_denied", "state", "other"),
        saved(null)), RpErrorCodes.STATE_MISMATCH);
    assertFailure(() -> processor.process(response(ResponseMode.QUERY, "error", "access_denied",
        "state", STATE.getValue(), "iss", "https://other.example.com"), saved(null)), RpErrorCodes.ISSUER_MISMATCH);
    assertFailure(() -> processor(metadata(true)).process(response(ResponseMode.QUERY, "error", "access_denied",
        "state", STATE.getValue()), saved(null)), RpErrorCodes.MISSING_ISSUER);
  }

  @Test
  void stateMustMatch() {
    final DefaultAuthenticationResponseProcessor processor = processor(metadata(false));
    assertFailure(() -> processor.process(response(ResponseMode.QUERY, "code", CODE), saved(null)),
        RpErrorCodes.STATE_MISMATCH);
    assertFailure(() -> processor.process(response(ResponseMode.QUERY, "code", CODE, "state", "other"), saved(null)),
        RpErrorCodes.STATE_MISMATCH);
  }

  @Test
  void savedRequestWithoutState() {
    final AuthenticationRequest request = new AuthenticationRequest.Builder(ResponseType.CODE, new Scope("openid"),
        new ClientID("rp"), URI.create("https://rp.example.com/callback"))
        .endpointURI(URI.create(ISSUER.getValue() + "/authorize"))
        .nonce(new Nonce())
        .build();
    final AuthenticationRequestState saved = new AuthenticationRequestState(request, ISSUER, null, Instant.now());
    assertThatThrownBy(() -> processor(metadata(false)).process(response(ResponseMode.QUERY, "code", CODE), saved))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("has no state");
  }

  @Test
  void issuerIsCheckedWhenPresent() throws Exception {
    final AtomicInteger calls = new AtomicInteger();
    final DefaultAuthenticationResponseProcessor processor = new DefaultAuthenticationResponseProcessor(issuer -> {
      calls.incrementAndGet();
      return metadata(true).apply(issuer);
    });
    assertThat(processor.process(response(ResponseMode.QUERY, "code", CODE, "state", STATE.getValue(),
        "iss", ISSUER.getValue()), saved(null)).getValue()).isEqualTo(CODE);
    assertFailure(() -> processor.process(response(ResponseMode.QUERY, "code", CODE, "state", STATE.getValue(),
        "iss", "https://other.example.com"), saved(null)), RpErrorCodes.ISSUER_MISMATCH);
    assertThat(calls).hasValue(0);
  }

  @Test
  void issuerAcceptedFromProviderThatDoesNotShowSupport() throws Exception {
    assertThat(processor(metadata(false)).process(response(ResponseMode.QUERY, "code", CODE,
        "state", STATE.getValue(), "iss", ISSUER.getValue()), saved(null)).getValue()).isEqualTo(CODE);
  }

  @Test
  void missingIssuerFollowsTheMetadata() throws Exception {
    assertThat(processor(metadata(false)).process(response(ResponseMode.QUERY, "code", CODE,
        "state", STATE.getValue()), saved(null)).getValue()).isEqualTo(CODE);
    assertFailure(() -> processor(metadata(true)).process(response(ResponseMode.QUERY, "code", CODE,
        "state", STATE.getValue()), saved(null)), RpErrorCodes.MISSING_ISSUER);
  }

  @Test
  void missingIssuerWhenRequired() throws Exception {
    final DefaultAuthenticationResponseProcessor processor = new DefaultAuthenticationResponseProcessor(issuer -> {
      throw new AssertionError("The metadata is not to be asked for");
    });
    processor.setRequireIssuer(true);
    assertFailure(() -> processor.process(response(ResponseMode.QUERY, "code", CODE, "state", STATE.getValue()),
        saved(null)), RpErrorCodes.MISSING_ISSUER);
    assertThat(processor.process(response(ResponseMode.QUERY, "code", CODE, "state", STATE.getValue(),
        "iss", ISSUER.getValue()), saved(null)).getValue()).isEqualTo(CODE);
  }

  @Test
  void unknownProvider() {
    assertFailure(() -> new DefaultAuthenticationResponseProcessor(issuer -> null).process(response(ResponseMode.QUERY,
        "code", CODE, "state", STATE.getValue()), saved(null)), RpErrorCodes.UNKNOWN_PROVIDER);
  }

  @Test
  void missingCode() {
    assertFailure(() -> processor(metadata(false)).process(response(ResponseMode.QUERY, "state", STATE.getValue()),
        saved(null)), RpErrorCodes.MISSING_CODE);
  }

  @Test
  void repeatedParameterIsRejected() {
    final Map<String, List<String>> parameters = new LinkedHashMap<>();
    parameters.put("code", List.of(CODE, "another"));
    parameters.put("state", List.of(STATE.getValue()));
    assertFailure(() -> processor(metadata(false)).process(
        new AuthenticationResponseParameters(ResponseMode.QUERY, parameters), saved(null)),
        RpErrorCodes.INVALID_AUTHENTICATION_RESPONSE);
  }

  @Test
  void jwtResponseIsRejected() {
    assertFailure(() -> processor(metadata(false)).process(response(ResponseMode.QUERY, "response", "eyJ.e30.x"),
        saved(null)), RpErrorCodes.INVALID_AUTHENTICATION_RESPONSE);
  }

  @Test
  void stateFromTheStore() throws Exception {
    final Map<State, AuthenticationRequestState> states = new HashMap<>();
    final AuthenticationRequestStateStore store = new AuthenticationRequestStateStore() {
      @Override
      public void save(final @NonNull AuthenticationRequestState state) {
        states.put(state.getAuthenticationRequest().getState(), state);
      }

      @Override
      public @Nullable AuthenticationRequestState remove(final @NonNull State state) {
        return states.remove(state);
      }
    };
    store.save(saved(null));
    final AuthenticationResponseParameters response =
        response(ResponseMode.QUERY, "code", CODE, "state", STATE.getValue());
    final AuthenticationRequestState state = store.remove(new State(response.getParameters().get("state").getFirst()));
    assertThat(state).isNotNull();
    assertThat(processor(metadata(false)).process(response, state).getValue()).isEqualTo(CODE);
    assertThat(store.remove(STATE)).isNull();
  }

  @Test
  @SuppressWarnings("DataFlowIssue") // The test checks that the parameters cannot be modified
  void parametersAreCopied() {
    final Map<String, List<String>> parameters = new LinkedHashMap<>();
    parameters.put("code", List.of(CODE));
    final AuthenticationResponseParameters response =
        new AuthenticationResponseParameters(ResponseMode.FORM_POST, parameters);
    parameters.put("state", List.of(STATE.getValue()));
    assertThat(response.getParameters()).containsOnlyKeys("code");
    assertThatThrownBy(() -> response.getParameters().put("state", List.of())).isInstanceOf(
        UnsupportedOperationException.class);
    assertThat(response.getResponseMode().getValue()).isEqualTo("form_post");
    assertThat(response.toString()).isEqualTo("form_post [code]");
  }

  /**
   * Asserts that a call fails with an {@link AuthenticationResponseException} with an error code.
   *
   * @param call the call
   * @param errorCode the expected error code
   */
  private static void assertFailure(final @NonNull Call call, final @NonNull String errorCode) {
    assertThatThrownBy(call::run).isInstanceOfSatisfying(AuthenticationResponseException.class,
        e -> assertThat(e.getErrorCode()).isEqualTo(errorCode));
  }

  /**
   * A call that may throw.
   */
  @FunctionalInterface
  private interface Call {

    /**
     * Makes the call.
     *
     * @throws Exception for any failure
     */
    void run() throws Exception;
  }

  /**
   * Gives a processor with the metadata of the OpenID Provider.
   *
   * @param metadata the metadata function
   * @return the processor
   */
  private static @NonNull DefaultAuthenticationResponseProcessor processor(
      final @NonNull Function<Issuer, @Nullable OIDCProviderMetadata> metadata) {
    return new DefaultAuthenticationResponseProcessor(metadata);
  }

  /**
   * Gives a metadata function for the OpenID Provider.
   *
   * @param issuerParameter whether the metadata has {@code authorization_response_iss_parameter_supported}
   * @return the function
   */
  private static @NonNull Function<Issuer, @Nullable OIDCProviderMetadata> metadata(
      final boolean issuerParameter) {
    final OIDCProviderMetadata metadata =
        new OIDCProviderMetadata(ISSUER, List.of(SubjectType.PUBLIC), URI.create(ISSUER.getValue() + "/jwks"));
    metadata.setSupportsAuthorizationResponseIssuerParam(issuerParameter);
    return issuer -> ISSUER.equals(issuer) ? metadata : null;
  }

  /**
   * Gives the received parameters of a response.
   *
   * @param mode how the response arrived
   * @param nameValues the names and values of the parameters
   * @return the parameters
   */
  private static @NonNull AuthenticationResponseParameters response(final @NonNull ResponseMode mode,
      final @NonNull String @NonNull ... nameValues) {
    final Map<String, List<String>> parameters = new LinkedHashMap<>();
    for (int i = 0; i < nameValues.length; i += 2) {
      parameters.put(nameValues[i], List.of(nameValues[i + 1]));
    }
    return new AuthenticationResponseParameters(mode, parameters);
  }

  /**
   * Gives the saved state of a request.
   *
   * @param responseMode the requested response mode, or {@code null} for none
   * @return the saved state
   */
  private static @NonNull AuthenticationRequestState saved(
      final com.nimbusds.oauth2.sdk.@Nullable ResponseMode responseMode) {
    final AuthenticationRequest request = new AuthenticationRequest.Builder(ResponseType.CODE, new Scope("openid"),
        new ClientID("rp"), URI.create("https://rp.example.com/callback"))
        .endpointURI(URI.create(ISSUER.getValue() + "/authorize"))
        .state(STATE)
        .nonce(new Nonce())
        .responseMode(responseMode)
        .build();
    return new AuthenticationRequestState(request, ISSUER, null, Instant.now());
  }

}
