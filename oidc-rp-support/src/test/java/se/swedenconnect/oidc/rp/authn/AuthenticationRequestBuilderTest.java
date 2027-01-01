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

import com.nimbusds.jose.Algorithm;
import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.RSADecrypter;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.EncryptedJWT;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.langtag.LangTag;
import com.nimbusds.oauth2.sdk.ResponseMode;
import com.nimbusds.oauth2.sdk.Scope;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.State;
import com.nimbusds.oauth2.sdk.pkce.CodeChallenge;
import com.nimbusds.oauth2.sdk.pkce.CodeChallengeMethod;
import com.nimbusds.openid.connect.sdk.AuthenticationRequest;
import com.nimbusds.openid.connect.sdk.Nonce;
import com.nimbusds.openid.connect.sdk.OIDCClaimsRequest;
import com.nimbusds.openid.connect.sdk.Prompt;
import com.nimbusds.openid.connect.sdk.SubjectType;
import com.nimbusds.openid.connect.sdk.claims.ACR;
import com.nimbusds.openid.connect.sdk.claims.ClaimsSetRequest;
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientMetadata;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import se.oidc.nimbus.claims.ParameterConstants;
import se.oidc.nimbus.signrequest.SignRequest;
import se.oidc.nimbus.signrequest.SignRequestParameterUtils;
import se.oidc.nimbus.usermessage.UserMessage;
import se.swedenconnect.oidc.core.ClockSettings;
import se.swedenconnect.oidc.core.UserAgentObject;
import se.swedenconnect.oidc.keys.KeySelectionException;
import se.swedenconnect.security.credential.BasicCredential;
import se.swedenconnect.security.credential.PkiCredential;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link AuthenticationRequestBuilder}.
 *
 * @author Martin Lindström
 */
class AuthenticationRequestBuilderTest {

  private static final String ISSUER = "https://op.example.com";

  private static final URI ENDPOINT = URI.create("https://op.example.com/authorize");

  private static final String CLIENT_ID = "rp-client";

  private static final URI REDIRECT_URI = URI.create("https://rp.example.com/callback");

  private static final Instant NOW = Instant.parse("2026-12-18T10:00:00Z");

  private static KeyPair rsa;

  private static RSAKey providerKey;

  @BeforeAll
  static void init() throws Exception {
    final KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
    generator.initialize(2048);
    rsa = generator.generateKeyPair();
    final KeyPair provider = generator.generateKeyPair();
    providerKey = new RSAKey.Builder((RSAPublicKey) provider.getPublic())
        .privateKey(provider.getPrivate())
        .keyID("op-enc")
        .keyUse(KeyUse.ENCRYPTION)
        .build();
  }

  @Test
  void plainRequest() throws Exception {
    final AuthenticationRequestContext context = this.builder()
        .scope("profile")
        .prompt(new Prompt(Prompt.Type.LOGIN))
        .maxAge(60)
        .acrValues(List.of("urn:example:acr:loa3"))
        .loginHint("user")
        .uiLocales(List.of(new LangTag("sv")))
        .build();
    final AuthenticationRequest request = context.request();
    assertThat(request.getEndpointURI()).isEqualTo(ENDPOINT);
    assertThat(request.getResponseType().toString()).isEqualTo("code");
    assertThat(request.getScope().toStringList()).containsExactly("openid", "profile");
    assertThat(request.getClientID().getValue()).isEqualTo(CLIENT_ID);
    assertThat(request.getRedirectionURI()).isEqualTo(REDIRECT_URI);
    assertThat(request.getState()).isEqualTo(context.state().getAuthenticationRequest().getState());
    assertThat(request.getNonce()).isEqualTo(context.state().getAuthenticationRequest().getNonce());
    assertThat(request.getPrompt().toString()).isEqualTo("login");
    assertThat(request.getMaxAge()).isEqualTo(60);
    assertThat(request.getACRValues()).hasSize(1);
    assertThat(request.getLoginHint()).isEqualTo("user");
    assertThat(request.getUILocales()).containsExactly(new LangTag("sv"));
    assertThat(request.getRequestObject()).isNull();
    assertThat(context.requestObject()).isNull();
    assertThat(request.getCodeChallengeMethod()).isEqualTo(CodeChallengeMethod.S256);
    assertThat(request.getCodeChallenge())
        .isEqualTo(CodeChallenge.compute(CodeChallengeMethod.S256,
            Objects.requireNonNull(context.state().getCodeVerifier())));
  }

  @Test
  void requestObjectLifetime() throws Exception {
    final AuthenticationRequestContext context = this.builder()
        .credential(credential())
        .requestObject(true)
        .requestObjectLifetime(Duration.ofSeconds(30))
        .build();
    final JWTClaimsSet claims = Objects.requireNonNull(context.requestObject()).getJWTClaimsSet();
    assertThat(claims.getStringClaim("response_type")).isEqualTo("code");
    assertThat(claims.getExpirationTime()).isEqualTo(Date.from(NOW.plusSeconds(30)));
    assertThatThrownBy(() -> new AuthenticationRequestBuilder().requestObjectLifetime(Duration.ZERO))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void userAgentObject() throws Exception {
    final AuthenticationRequestContext plain = this.builder().build();
    assertThat(plain.userAgentObject().getMethod()).isEqualTo(UserAgentObject.Method.GET);
    assertThat(plain.userAgentObject().getUri()).isEqualTo(ENDPOINT);
    assertThat(AuthenticationRequest.parse(plain.userAgentObject().toRedirectUri()).toParameters())
        .isEqualTo(plain.request().toParameters());
    assertThat(plain.userAgentObject().getParameters()).isEqualTo(plain.request().toParameters());

    final AuthenticationRequestContext withRequestObject = this.builder().credential(credential())
        .requestObject(true)
        .build();
    assertThat(withRequestObject.userAgentObject().getMethod()).isEqualTo(UserAgentObject.Method.POST);
    assertThat(withRequestObject.userAgentObject().getParameters())
        .containsOnlyKeys("response_type", "client_id", "scope", "request");

    assertThat(this.builder().method(UserAgentObject.Method.POST).build().userAgentObject().getMethod())
        .isEqualTo(UserAgentObject.Method.POST);
    assertThat(this.builder().credential(credential()).requestObject(true).method(UserAgentObject.Method.GET).build()
        .userAgentObject().getMethod())
        .isEqualTo(UserAgentObject.Method.GET);
  }

  @Test
  void stateHoldsTheCompleteRequest() throws Exception {
    final UserMessage userMessage = new UserMessage();
    userMessage.addMessage(new UserMessage.Message("Hej", "sv"));
    final OIDCProviderMetadata metadata = providerMetadata();
    metadata.setSupportsRequestURIParam(true);
    final AuthenticationRequestContext context = this.builder()
        .providerMetadata(metadata)
        .credential(credential())
        .requestUri(URI.create("https://rp.example.com/request/1"))
        .maxAge(60)
        .acrValues("urn:example:acr:loa3")
        .userMessage(userMessage)
        .build();
    assertThat(context.request().getState()).isNull();
    assertThat(context.request().getRequestURI()).isEqualTo(URI.create("https://rp.example.com/request/1"));

    // The state survives serialization and holds every parameter, also those only in the request object
    final java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream();
    try (final java.io.ObjectOutputStream out = new java.io.ObjectOutputStream(bytes)) {
      out.writeObject(context.state());
    }
    final AuthenticationRequestState state;
    try (final java.io.ObjectInputStream in =
        new java.io.ObjectInputStream(new java.io.ByteArrayInputStream(bytes.toByteArray()))) {
      state = (AuthenticationRequestState) in.readObject();
    }
    final AuthenticationRequest request = state.getAuthenticationRequest();
    final JWTClaimsSet requestObject = Objects.requireNonNull(context.requestObject()).getJWTClaimsSet();
    assertThat(request.getState().getValue()).isEqualTo(requestObject.getStringClaim("state"));
    assertThat(request.getNonce().getValue()).isEqualTo(requestObject.getStringClaim("nonce"));
    assertThat(request.getRedirectionURI()).isEqualTo(REDIRECT_URI);
    assertThat(request.getMaxAge()).isEqualTo(60);
    assertThat(request.getACRValues()).hasSize(1);
    assertThat(request.getEndpointURI()).isEqualTo(ENDPOINT);
    assertThat(request.getRequestObject()).isNull();
    assertThat(request.getRequestURI()).isNull();
    assertThat(state.getIssuer()).isEqualTo(new Issuer(ISSUER));
    assertThat(state.getCodeVerifier()).isEqualTo(context.state().getCodeVerifier());
    assertThat(state.getCodeVerifier()).isNotNull();
    assertThat(state.getCreated()).isEqualTo(NOW);
    assertThat(state.getUserMessage()).isEqualTo(userMessage);
    assertThat(state.getSignRequest()).isNull();
    assertThat(this.builder().build().state().getUserMessage()).isNull();
  }

  @Test
  void scopeFromStrings() throws Exception {
    assertThat(this.builder().scope("profile", "openid", "email").build().request().getScope().toStringList())
        .containsExactly("openid", "profile", "email");
    assertThat(this.builder().scope("profile").scope((String[]) null).build().request().getScope().toStringList())
        .containsExactly("openid");
    assertThat(this.builder().scope(new Scope("email", "profile")).build().request().getScope().toStringList())
        .containsExactly("openid", "email", "profile");
    assertThatThrownBy(() -> new AuthenticationRequestBuilder().scope("profile", ""))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  @SuppressWarnings("DataFlowIssue") // The test checks that a null value is rejected
  void promptFromTypes() throws Exception {
    assertThat(this.builder().prompt(Prompt.Type.LOGIN, Prompt.Type.CONSENT).build().request().getPrompt()
        .toStringList())
        .containsExactly("login", "consent");
    assertThat(this.builder().prompt(Prompt.Type.LOGIN).prompt((Prompt.Type[]) null).build().request().getPrompt())
        .isNull();
    assertThatThrownBy(() -> new AuthenticationRequestBuilder().prompt(Prompt.Type.LOGIN, null))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void acrValuesAndUiLocalesFromValues() throws Exception {
    final AuthenticationRequest request = this.builder()
        .acrValues("urn:example:acr:loa3", "urn:example:acr:loa2")
        .uiLocales(new LangTag("sv"), new LangTag("en"))
        .build()
        .request();
    assertThat(request.getACRValues()).extracting(ACR::getValue)
        .containsExactly("urn:example:acr:loa3", "urn:example:acr:loa2");
    assertThat(request.getUILocales()).containsExactly(new LangTag("sv"), new LangTag("en"));

    final AuthenticationRequest cleared = this.builder()
        .acrValues("urn:example:acr:loa3").acrValues((String[]) null)
        .uiLocales(new LangTag("sv")).uiLocales((LangTag[]) null)
        .build()
        .request();
    assertThat(cleared.getACRValues()).isNull();
    assertThat(cleared.getUILocales()).isNull();
  }

  @Test
  void givenStateAndNonceAreUsed() throws Exception {
    final AuthenticationRequestContext context = this.builder()
        .state(new State("s-1"))
        .nonce(new Nonce("n-1"))
        .build();
    assertThat(context.state().getAuthenticationRequest().getState().getValue()).isEqualTo("s-1");
    assertThat(context.state().getAuthenticationRequest().getNonce().getValue()).isEqualTo("n-1");
    assertThat(context.request().getState().getValue()).isEqualTo("s-1");
  }

  @Test
  void pkce() throws Exception {
    assertThat(this.builder().pkce(false).build().state().getCodeVerifier()).isNull();

    final OIDCProviderMetadata plainOnly = providerMetadata();
    plainOnly.setCodeChallengeMethods(List.of(CodeChallengeMethod.PLAIN));
    final AuthenticationRequestContext context = this.builder().providerMetadata(plainOnly).build();
    assertThat(context.state().getCodeVerifier()).isNull();
    assertThat(context.request().getCodeChallenge()).isNull();

    final OIDCProviderMetadata s256 = providerMetadata();
    s256.setCodeChallengeMethods(List.of(CodeChallengeMethod.PLAIN, CodeChallengeMethod.S256));
    assertThat(this.builder().providerMetadata(s256).build().state().getCodeVerifier()).isNotNull();
  }

  @Test
  void responseModeMustBeSupported() throws Exception {
    final OIDCProviderMetadata metadata = providerMetadata();
    metadata.setResponseModes(List.of(ResponseMode.QUERY, ResponseMode.FORM_POST));
    assertThat(this.builder().providerMetadata(metadata).responseMode(ResponseMode.FORM_POST).build().request()
        .getResponseMode()).isEqualTo(ResponseMode.FORM_POST);
    assertThat(this.builder().responseMode(ResponseMode.FORM_POST).build().request().getResponseMode())
        .isEqualTo(ResponseMode.FORM_POST);
    assertThatThrownBy(() -> this.builder().providerMetadata(metadata).responseMode(ResponseMode.FRAGMENT).build())
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("response mode");
  }

  @Test
  void extensionParameters() throws Exception {
    final UserMessage userMessage = new UserMessage();
    userMessage.addMessage(new UserMessage.Message("Hej", "sv"));
    final AuthenticationRequest request = this.builder()
        .userMessage(userMessage)
        .authnProvider("https://idp.example.com")
        .originalClientId("original")
        .originalClientToken("dG9rZW4=")
        .parameter("custom", "value")
        .parameter("structured", Map.of("a", 1))
        .build()
        .request();
    final Map<String, List<String>> parameters = request.getCustomParameters();
    assertThat(UserMessage.parse(net.minidev.json.JSONValue.parse(
        parameters.get(ParameterConstants.USER_MESSAGE_PARAM_NAME).getFirst(), net.minidev.json.JSONObject.class)))
        .isEqualTo(userMessage);
    assertThat(parameters.get(ParameterConstants.REQUESTED_PROVIDER_PARAM_NAME))
        .containsExactly("https://idp.example.com");
    assertThat(parameters.get(ParameterConstants.ORIGINAL_CLIENT_ID_PARAM_NAME)).containsExactly("original");
    assertThat(parameters.get(ParameterConstants.ORIGINAL_CLIENT_TOKEN_PARAM_NAME)).containsExactly("dG9rZW4=");
    assertThat(parameters.get("custom")).containsExactly("value");
    assertThat(parameters.get("structured")).containsExactly("{\"a\":1}");
  }

  @Test
  void invalidParameters() {
    assertThatThrownBy(() -> new AuthenticationRequestBuilder().parameter("nonce", "n"))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new AuthenticationRequestBuilder()
        .parameter(ParameterConstants.USER_MESSAGE_PARAM_NAME, "m"))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new AuthenticationRequestBuilder()
        .parameter(ParameterConstants.SIGN_REQUEST_PARAM_NAME, "s"))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new AuthenticationRequestBuilder().parameter("x", new Object()))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new AuthenticationRequestBuilder().parameter("x", Map.of("a", new Object())))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new AuthenticationRequestBuilder().parameter("x", Map.of(1, "a")))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new AuthenticationRequestBuilder().maxAge(-1))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void requestObjectByValue() throws Exception {
    final UserMessage userMessage = new UserMessage();
    userMessage.addMessage(new UserMessage.Message("Hej", "sv"));
    final OIDCClaimsRequest claims = new OIDCClaimsRequest()
        .withIDTokenClaimsRequest(new ClaimsSetRequest().add("acr"));
    final AuthenticationRequestContext context = this.builder()
        .credential(credential())
        .requestObject(true)
        .maxAge(60)
        .claims(claims)
        .userMessage(userMessage)
        .parameter("structured", Map.of("a", 1))
        .build();
    final AuthenticationRequest request = context.request();
    assertThat(request.getRequestObject()).isSameAs(context.requestObject());
    assertThat(request.getResponseType().toString()).isEqualTo("code");
    assertThat(request.getClientID().getValue()).isEqualTo(CLIENT_ID);
    assertThat(request.getScope().toStringList()).containsExactly("openid");
    assertThat(request.getState()).isNull();
    assertThat(request.toURI().getQuery()).doesNotContain("nonce");

    final SignedJWT jwt = (SignedJWT) Objects.requireNonNull(context.requestObject());
    assertThat(jwt.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.RS256);
    assertThat(jwt.getHeader().getType()).isEqualTo(AuthenticationRequestBuilder.REQUEST_OBJECT_TYPE);
    assertThat(jwt.getHeader().getKeyID()).isEqualTo("rp-sign");
    assertThat(jwt.verify(new RSASSAVerifier((RSAPublicKey) rsa.getPublic()))).isTrue();
    final JWTClaimsSet claimsSet = jwt.getJWTClaimsSet();
    assertThat(claimsSet.getIssuer()).isEqualTo(CLIENT_ID);
    assertThat(claimsSet.getAudience()).containsExactly(ISSUER);
    assertThat(claimsSet.getIssueTime()).isEqualTo(Date.from(NOW));
    assertThat(claimsSet.getExpirationTime())
        .isEqualTo(Date.from(NOW.plus(AuthenticationRequestBuilder.DEFAULT_REQUEST_OBJECT_LIFETIME)));
    assertThat(claimsSet.getJWTID()).isNotBlank();
    assertThat(claimsSet.getStringClaim("client_id")).isEqualTo(CLIENT_ID);
    assertThat(claimsSet.getStringClaim("response_type")).isEqualTo("code");
    assertThat(claimsSet.getStringClaim("redirect_uri")).isEqualTo(REDIRECT_URI.toString());
    final AuthenticationRequest saved = context.state().getAuthenticationRequest();
    assertThat(claimsSet.getStringClaim("state")).isEqualTo(saved.getState().getValue());
    assertThat(claimsSet.getStringClaim("nonce")).isEqualTo(saved.getNonce().getValue());
    assertThat(claimsSet.getStringClaim("code_challenge")).isNotBlank();
    assertThat(claimsSet.getIntegerClaim("max_age")).isEqualTo(60);
    assertThat(claimsSet.getJSONObjectClaim("claims")).containsKey("id_token");
    assertThat(claimsSet.getJSONObjectClaim(ParameterConstants.USER_MESSAGE_PARAM_NAME)).isNotNull();
    assertThat(claimsSet.getJSONObjectClaim("structured")).containsEntry("a", 1);
  }

  @Test
  void signRequestAsParameter() throws Exception {
    final SignRequest signRequest = signRequest();
    final AuthenticationRequestContext context = this.builder()
        .credential(credential())
        .signRequest(signRequest)
        .build();
    assertThat(context.requestObject()).isNull();
    final SignedJWT jwt = (SignedJWT) Objects.requireNonNull(
        SignRequestParameterUtils.getSignRequestJWT(context.request()));
    assertThat(jwt.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.RS256);
    assertThat(jwt.getHeader().getType()).isEqualTo(JOSEObjectType.JWT);
    assertThat(jwt.getHeader().getKeyID()).isEqualTo("rp-sign");
    assertThat(jwt.verify(new RSASSAVerifier((RSAPublicKey) rsa.getPublic()))).isTrue();
    final JWTClaimsSet claimsSet = jwt.getJWTClaimsSet();
    assertThat(claimsSet.getIssuer()).isEqualTo(CLIENT_ID);
    assertThat(claimsSet.getAudience()).containsExactly(ISSUER);
    assertThat(claimsSet.getIssueTime()).isEqualTo(Date.from(NOW));
    assertThat(claimsSet.getExpirationTime())
        .isEqualTo(Date.from(NOW.plus(AuthenticationRequestBuilder.DEFAULT_REQUEST_OBJECT_LIFETIME)));
    assertThat(claimsSet.getJWTID()).isNotBlank();
    assertThat(SignRequest.parse(new net.minidev.json.JSONObject(claimsSet.toJSONObject()))).isEqualTo(signRequest);
    assertThat(context.state().getSignRequest()).isEqualTo(signRequest);

    // The request can be parsed by the OpenID Provider
    final AuthenticationRequest parsed = AuthenticationRequest.parse(context.request().toURI());
    assertThat(SignRequestParameterUtils.getSignRequestJWT(parsed)).isNotNull();

    assertThatThrownBy(() -> this.builder().signRequest(signRequest).build())
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("sign request");
  }

  @Test
  void signRequestInRequestObject() throws Exception {
    final SignRequest signRequest = signRequest();
    final AuthenticationRequestContext context = this.builder()
        .credential(credential())
        .requestObject(true)
        .signRequest(signRequest)
        .build();
    assertThat(context.request().getCustomParameters()).doesNotContainKey(ParameterConstants.SIGN_REQUEST_PARAM_NAME);
    assertThat(SignRequestParameterUtils.getSignRequest(
        Objects.requireNonNull(context.requestObject()).getJWTClaimsSet())).isEqualTo(signRequest);
    assertThat(context.state().getSignRequest()).isEqualTo(signRequest);
  }

  @Test
  void requestObjectWhenRequired() throws Exception {
    final OIDCProviderMetadata metadata = providerMetadata();
    metadata.setRequiresSignedRequestObject(true);
    final AuthenticationRequestContext context =
        this.builder().providerMetadata(metadata).credential(credential()).build();
    assertThat(context.requestObject()).isNotNull();

    assertThatThrownBy(() -> this.builder().providerMetadata(metadata).build())
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("No keys");
  }

  @Test
  void requestObjectMustBeSupported() {
    final OIDCProviderMetadata noValue = providerMetadata();
    noValue.setSupportsRequestParam(false);
    assertThatThrownBy(() -> this.builder().providerMetadata(noValue).credential(credential()).requestObject(true)
        .build())
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("by value");

    final OIDCProviderMetadata noReference = providerMetadata();
    noReference.setSupportsRequestURIParam(false);
    assertThatThrownBy(() -> this.builder().providerMetadata(noReference).credential(credential())
        .requestUri(URI.create("https://rp.example.com/ro/1")).build())
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("by reference");
  }

  @Test
  void requestObjectByReference() throws Exception {
    final URI requestUri = URI.create("https://rp.example.com/ro/1");
    final AuthenticationRequestContext context = this.builder()
        .credential(credential())
        .requestUri(requestUri)
        .build();
    assertThat(context.request().getRequestURI()).isEqualTo(requestUri);
    assertThat(context.request().getRequestObject()).isNull();
    assertThat(context.requestObject()).isInstanceOf(SignedJWT.class);
  }

  @Test
  void registeredSigningAlgorithm() throws Exception {
    final OIDCClientMetadata clientMetadata = new OIDCClientMetadata();
    clientMetadata.setRequestObjectJWSAlg(JWSAlgorithm.PS256);
    final AuthenticationRequestContext context = this.builder()
        .credential(credential())
        .clientMetadata(clientMetadata)
        .requestObject(true)
        .build();
    assertThat(Objects.requireNonNull(context.requestObject()).getHeader().getAlgorithm())
        .isEqualTo(JWSAlgorithm.PS256);

    clientMetadata.setRequestObjectJWSAlg(JWSAlgorithm.ES256);
    assertThatThrownBy(() -> this.builder().credential(credential()).clientMetadata(clientMetadata)
        .requestObject(true).build())
        .isInstanceOf(KeySelectionException.class);
  }

  @Test
  void encryptedRequestObject() throws Exception {
    final OIDCProviderMetadata metadata = providerMetadata();
    metadata.setRequestObjectJWEAlgs(List.of(JWEAlgorithm.RSA_OAEP_256));
    metadata.setRequestObjectJWEEncs(List.of(EncryptionMethod.A256GCM));
    final AuthenticationRequestContext context = this.builder()
        .providerMetadata(metadata)
        .providerKeys(new JWKSet(providerKey.toPublicJWK()))
        .credential(credential())
        .encryptRequestObject(true)
        .build();
    final EncryptedJWT jwt = (EncryptedJWT) Objects.requireNonNull(context.requestObject());
    assertThat(context.request().getRequestObject()).isSameAs(jwt);
    assertThat(jwt.getHeader().getAlgorithm()).isEqualTo(JWEAlgorithm.RSA_OAEP_256);
    assertThat(jwt.getHeader().getEncryptionMethod()).isEqualTo(EncryptionMethod.A256GCM);
    jwt.decrypt(new RSADecrypter(providerKey));
    final SignedJWT inner = jwt.getPayload().toSignedJWT();
    assertThat(inner.verify(new RSASSAVerifier((RSAPublicKey) rsa.getPublic()))).isTrue();
    assertThat(inner.getJWTClaimsSet().getStringClaim("state"))
        .isEqualTo(context.state().getAuthenticationRequest().getState().getValue());

    // Without the OpenID Provider's keys, the request object is sent signed only
    assertThat(this.builder().providerMetadata(metadata).credential(credential()).encryptRequestObject(true).build()
        .requestObject()).isInstanceOf(SignedJWT.class);
  }

  @Test
  void unsignedRequestObject() throws Exception {
    final AuthenticationRequestContext context = this.builder()
        .requestObject(true)
        .signRequestObject(false)
        .build();
    final PlainJWT jwt = (PlainJWT) Objects.requireNonNull(context.requestObject());
    assertThat(jwt.getHeader().getAlgorithm()).isEqualTo(Algorithm.NONE);
    assertThat(jwt.getHeader().getType()).isEqualTo(AuthenticationRequestBuilder.REQUEST_OBJECT_TYPE);
    assertThat(jwt.getJWTClaimsSet().getStringClaim("state"))
        .isEqualTo(context.state().getAuthenticationRequest().getState().getValue());
    assertThat(jwt.getJWTClaimsSet().getIssuer()).isEqualTo(CLIENT_ID);
    assertThat(context.request().getRequestObject()).isSameAs(jwt);

    // Registered none gives an unsigned request object
    final OIDCClientMetadata none = new OIDCClientMetadata();
    none.setRequestObjectJWSAlg(JWSAlgorithm.parse("none"));
    assertThat(this.builder().clientMetadata(none).requestObject(true).build().requestObject())
        .isInstanceOf(PlainJWT.class);

    // A sign request sent as a parameter is still signed when none is registered
    final SignedJWT signRequestJwt = (SignedJWT) Objects.requireNonNull(SignRequestParameterUtils.getSignRequestJWT(
        this.builder().clientMetadata(none).credential(credential()).signRequest(signRequest()).build().request()));
    assertThat(signRequestJwt.verify(new RSASSAVerifier((RSAPublicKey) rsa.getPublic()))).isTrue();
  }

  @Test
  void unsignedRequestObjectFailures() {
    final OIDCClientMetadata rs256 = new OIDCClientMetadata();
    rs256.setRequestObjectJWSAlg(JWSAlgorithm.RS256);
    assertThatThrownBy(() -> this.builder().clientMetadata(rs256).requestObject(true).signRequestObject(false).build())
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("RS256");

    final OIDCClientMetadata none = new OIDCClientMetadata();
    none.setRequestObjectJWSAlg(JWSAlgorithm.parse("none"));
    assertThatThrownBy(() -> this.builder().clientMetadata(none).credential(credential()).requestObject(true)
        .signRequestObject(true).build())
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("none");

    final OIDCProviderMetadata required = providerMetadata();
    required.setRequiresSignedRequestObject(true);
    assertThatThrownBy(() -> this.builder().providerMetadata(required).signRequestObject(false).build())
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("requires a signed request object");

    assertThatThrownBy(() -> this.builder().credential(credential()).requestObject(true).signRequestObject(false)
        .signRequest(signRequest()).build())
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("sign request");
  }

  @Test
  void unsignedEncryptedRequestObject() throws Exception {
    final OIDCProviderMetadata metadata = providerMetadata();
    metadata.setRequestObjectJWEAlgs(List.of(JWEAlgorithm.RSA_OAEP_256));
    metadata.setRequestObjectJWEEncs(List.of(EncryptionMethod.A256GCM));
    final AuthenticationRequestContext context = this.builder()
        .providerMetadata(metadata)
        .providerKeys(new JWKSet(providerKey.toPublicJWK()))
        .credential(credential())
        .encryptRequestObject(true)
        .signRequestObject(false)
        .build();
    final EncryptedJWT jwt = (EncryptedJWT) Objects.requireNonNull(context.requestObject());
    jwt.decrypt(new RSADecrypter(providerKey));
    assertThat(jwt.getJWTClaimsSet().getStringClaim("state"))
        .isEqualTo(context.state().getAuthenticationRequest().getState().getValue());

    // Without the OpenID Provider's keys, the request object is sent neither signed nor encrypted
    assertThat(this.builder().providerMetadata(metadata).credential(credential()).encryptRequestObject(true)
        .signRequestObject(false).build().requestObject()).isInstanceOf(PlainJWT.class);

    // The setting is copied
    assertThat(AuthenticationRequestBuilder.from(this.builder().requestObject(true).signRequestObject(false)).build()
        .requestObject()).isInstanceOf(PlainJWT.class);
  }

  @Test
  void manualValuesWithoutMetadata() throws Exception {
    final URI endpoint = URI.create("https://op2.example.com/auth");
    final AuthenticationRequestBuilder builder = new AuthenticationRequestBuilder()
        .issuer("https://op2.example.com")
        .authorizationEndpoint(endpoint)
        .clientId(CLIENT_ID)
        .redirectUri(REDIRECT_URI)
        .clockSettings(new ClockSettings(Clock.fixed(NOW, ZoneOffset.UTC), ClockSettings.DEFAULT_CLOCK_SKEW))
        .credential(credential());

    final AuthenticationRequestContext plain = AuthenticationRequestBuilder.from(builder)
        .responseMode(ResponseMode.FORM_POST)
        .signRequest(signRequest())
        .build();
    assertThat(plain.request().getEndpointURI()).isEqualTo(endpoint);
    assertThat(plain.userAgentObject().getUri()).isEqualTo(endpoint);
    assertThat(plain.state().getIssuer()).isEqualTo(new Issuer("https://op2.example.com"));
    assertThat(plain.state().getCodeVerifier()).isNotNull();
    assertThat(plain.state().getSignRequest()).isNotNull();

    final AuthenticationRequestContext byReference = AuthenticationRequestBuilder.from(builder)
        .requestUri(URI.create("https://rp.example.com/request/1"))
        .build();
    final SignedJWT jwt = (SignedJWT) Objects.requireNonNull(byReference.requestObject());
    assertThat(jwt.verify(new RSASSAVerifier((RSAPublicKey) rsa.getPublic()))).isTrue();
    assertThat(jwt.getJWTClaimsSet().getAudience()).containsExactly("https://op2.example.com");
  }

  @Test
  @SuppressWarnings("HttpUrlsUsage") // The test checks that an http issuer is rejected
  void issuerIsValidated() {
    for (final String invalid : List.of("", "op.example.com", "http://op.example.com", "https:///path",
        "https://op.example.com?a=b", "https://op.example.com#f", "https://op example.com")) {
      assertThatThrownBy(() -> new AuthenticationRequestBuilder().issuer(invalid))
          .as(invalid)
          .isInstanceOf(IllegalArgumentException.class);
    }
    new AuthenticationRequestBuilder()
        .issuer("https://op.example.com")
        .issuer("https://op.example.com:8443/tenant/1")
        .issuer(null);
  }

  @Test
  void manualValuesOverrideTheMetadata() throws Exception {
    final URI endpoint = URI.create("https://op.example.com/other");
    final AuthenticationRequestContext context = this.builder()
        .issuer("https://other.example.com")
        .authorizationEndpoint(endpoint)
        .build();
    assertThat(context.request().getEndpointURI()).isEqualTo(endpoint);
    assertThat(context.state().getIssuer()).isEqualTo(new Issuer("https://other.example.com"));
  }

  @Test
  void missingSettings() {
    assertThatThrownBy(() -> new AuthenticationRequestBuilder().clientId(CLIENT_ID).redirectUri(REDIRECT_URI)
        .authorizationEndpoint(ENDPOINT).build())
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("issuer");
    assertThatThrownBy(() -> new AuthenticationRequestBuilder().clientId(CLIENT_ID).redirectUri(REDIRECT_URI)
        .issuer(ISSUER).build())
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("authorization endpoint");
    assertThatThrownBy(() -> new AuthenticationRequestBuilder().clientId(CLIENT_ID).redirectUri(REDIRECT_URI).build())
        .isInstanceOf(IllegalStateException.class);
    final OIDCProviderMetadata noEndpoint = providerMetadata();
    noEndpoint.setAuthorizationEndpointURI(null);
    assertThatThrownBy(() -> this.builder().providerMetadata(noEndpoint).build())
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("authorization endpoint");
    final OIDCProviderMetadata par = providerMetadata();
    par.requiresPushedAuthorizationRequests(true);
    assertThatThrownBy(() -> this.builder().providerMetadata(par).build())
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("pushed authorization requests");
  }

  @Test
  void copiesTheSettings() throws Exception {
    final AuthenticationRequestBuilder template = this.builder().credential(credential()).requestObject(true)
        .parameter("custom", "value")
        .signRequest(signRequest())
        .method(UserAgentObject.Method.GET);
    final AuthenticationRequestContext copy = AuthenticationRequestBuilder.from(template)
        .requestObject(false)
        .parameter("custom", null)
        .build();
    assertThat(copy.requestObject()).isNull();
    assertThat(copy.request().getCustomParameters()).doesNotContainKey("custom");
    final AuthenticationRequestContext original = template.build();
    assertThat(original.requestObject()).isNotNull();
    assertThat(Objects.requireNonNull(original.requestObject()).getJWTClaimsSet().getStringClaim("custom"))
        .isEqualTo("value");
    assertThat(SignRequestParameterUtils.getSignRequestJWT(copy.request())).isNotNull();
    assertThat(copy.userAgentObject().getMethod()).isEqualTo(UserAgentObject.Method.GET);
  }

  private AuthenticationRequestBuilder builder() {
    return new AuthenticationRequestBuilder()
        .providerMetadata(providerMetadata())
        .clientId(CLIENT_ID)
        .redirectUri(REDIRECT_URI)
        .clockSettings(new ClockSettings(Clock.fixed(NOW, ZoneOffset.UTC), ClockSettings.DEFAULT_CLOCK_SKEW));
  }

  private static OIDCProviderMetadata providerMetadata() {
    final OIDCProviderMetadata metadata = new OIDCProviderMetadata(new Issuer(ISSUER), List.of(SubjectType.PUBLIC),
        URI.create(ISSUER + "/jwks"));
    metadata.setAuthorizationEndpointURI(ENDPOINT);
    metadata.setSupportsRequestParam(true);
    metadata.setRequestObjectJWSAlgs(List.of(JWSAlgorithm.RS256, JWSAlgorithm.PS256));
    return metadata;
  }

  private static SignRequest signRequest() {
    final UserMessage signMessage = new UserMessage();
    signMessage.addMessage(new UserMessage.Message("Jag skriver under", "sv"));
    return new SignRequest("data to sign".getBytes(StandardCharsets.UTF_8), signMessage);
  }

  private static PkiCredential credential() {
    final PkiCredential credential = new BasicCredential(rsa);
    credential.getMetadata().setKeyId("rp-sign");
    return credential;
  }

}
