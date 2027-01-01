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
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWEObject;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.PlainHeader;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.EncryptedJWT;
import com.nimbusds.jwt.JWT;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.langtag.LangTag;
import com.nimbusds.oauth2.sdk.ResponseMode;
import com.nimbusds.oauth2.sdk.ResponseType;
import com.nimbusds.oauth2.sdk.Scope;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.id.Identifier;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.State;
import com.nimbusds.oauth2.sdk.pkce.CodeChallengeMethod;
import com.nimbusds.oauth2.sdk.pkce.CodeVerifier;
import com.nimbusds.openid.connect.sdk.AuthenticationRequest;
import com.nimbusds.openid.connect.sdk.Nonce;
import com.nimbusds.openid.connect.sdk.OIDCClaimsRequest;
import com.nimbusds.openid.connect.sdk.OIDCScopeValue;
import com.nimbusds.openid.connect.sdk.Prompt;
import com.nimbusds.openid.connect.sdk.claims.ACR;
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientMetadata;
import net.minidev.json.JSONValue;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.oidc.nimbus.claims.ParameterConstants;
import se.oidc.nimbus.signrequest.SignRequest;
import se.oidc.nimbus.usermessage.UserMessage;
import se.swedenconnect.oidc.core.ClockSettings;
import se.swedenconnect.oidc.core.UserAgentObject;
import se.swedenconnect.oidc.keys.AbstractKeysBuilder;
import se.swedenconnect.oidc.keys.ApplicationKeys;
import se.swedenconnect.oidc.keys.EncryptionRequirements;
import se.swedenconnect.oidc.keys.KeySelectionException;
import se.swedenconnect.oidc.keys.SigningRequirements;

import java.net.URI;
import java.net.URISyntaxException;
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
 * Builder of authentication requests for the authorization code flow, OpenID Connect Core 1.0, Section 3.1.2.1. The
 * response type is always {@code code}. The request is sent through the user's browser to the OpenID Provider's
 * authorization endpoint, with {@code GET}, or with {@code POST} when a request object is used, unless the application
 * chooses the method. {@code state} and {@code nonce} are created when they are not given, and PKCE (RFC 7636) is used
 * with {@code S256} unless the OpenID Provider lists code challenge methods without {@code S256}.
 * <p>
 * The OpenID Provider's issuer and authorization endpoint are taken from its metadata, or set with their own methods.
 * When the metadata is given, the request is checked against what the OpenID Provider supports, and the algorithms of
 * the request object are chosen from it.
 * </p>
 * <p>
 * The parameters can be sent in a request object (OpenID Connect Core 1.0, Section 6, and RFC 9101). It is
 * used when the application asks for it, gives a {@code request_uri}, or asks for encryption, and when the OpenID
 * Provider requires it ({@code require_signed_request_object}). The request object is passed by value, or by
 * reference when a {@code request_uri} is given, in which case the application makes the request object available
 * there. It holds the parameters with their JSON values, for example, {@code claims} as a JSON object, and the claims
 * {@code iss}, {@code aud}, {@code iat}, {@code exp}, and {@code jti}. It is signed with the algorithm the Relying
 * Party has registered in {@code request_object_signing_alg}, or with one of the OpenID Provider's
 * {@code request_object_signing_alg_values_supported}, unless the application turns signing off or the Relying Party
 * has registered {@code none}. When the application asks for encryption, it is encrypted to the OpenID Provider's keys
 * if they allow it, and sent without encryption otherwise.
 * </p>
 * <p>
 * The parameters of the Swedish OpenID Connect profile, from Authentication Request Parameter Extensions for the
 * Swedish OpenID Connect Profile and Signature Extension for OpenID Connect, have methods of their own. Other
 * parameters are set with {@link #parameter(String, Object)}.
 * </p>
 * <p>
 * Pushed authorization requests (RFC 9126) are not supported, so the build fails when the OpenID Provider requires
 * them.
 * </p>
 * <p>
 * The builder can be kept with the settings that are the same for all requests, and copied with
 * {@link #from(AuthenticationRequestBuilder)} for each request.
 * </p>
 *
 * @author Martin Lindström
 */
public class AuthenticationRequestBuilder extends AbstractKeysBuilder<AuthenticationRequestBuilder> {

  /** The default lifetime of a request object, 5 minutes. */
  public static final Duration DEFAULT_REQUEST_OBJECT_LIFETIME = Duration.ofMinutes(5);

  /** The {@code typ} of a request object, RFC 9101, Section 4. */
  public static final JOSEObjectType REQUEST_OBJECT_TYPE = new JOSEObjectType("oauth-authz-req+jwt");

  /** Logger. */
  private static final Logger log = LoggerFactory.getLogger(AuthenticationRequestBuilder.class);

  /** The type of JWT, for log entries and messages. */
  private static final String LABEL = "request object";

  /** The type of JWT of a sign request sent as a parameter, for log entries and messages. */
  private static final String SIGN_REQUEST_LABEL = "sign request";

  /** The parameters that are set with the named methods of the builder, or by the builder itself. */
  private static final Set<String> DEFINED_PARAMETERS = Set.of(
      "response_type", "client_id", "redirect_uri", "scope", "state", "nonce", "response_mode", "prompt", "max_age",
      "acr_values", "login_hint", "ui_locales", "claims", "request", "request_uri", "code_challenge",
      "code_challenge_method", "iss", "aud", "iat", "exp", "jti",
      ParameterConstants.USER_MESSAGE_PARAM_NAME, ParameterConstants.REQUESTED_PROVIDER_PARAM_NAME,
      ParameterConstants.ORIGINAL_CLIENT_ID_PARAM_NAME, ParameterConstants.ORIGINAL_CLIENT_TOKEN_PARAM_NAME,
      ParameterConstants.SIGN_REQUEST_PARAM_NAME);

  /** The OpenID Provider's metadata. */
  private OIDCProviderMetadata providerMetadata;

  /** The OpenID Provider's issuer, which overrides the metadata. */
  private String issuer;

  /** The OpenID Provider's authorization endpoint, which overrides the metadata. */
  private URI authorizationEndpoint;

  /** The OpenID Provider's public keys. */
  private JWKSet providerKeys;

  /** The client ID. */
  private String clientId;

  /** The redirect URI. */
  private URI redirectUri;

  /** The Relying Party's metadata. */
  private OIDCClientMetadata clientMetadata;

  /** The clock settings. */
  private ClockSettings clockSettings;

  /** The scope. */
  private Scope scope;

  /** The state. */
  private State state;

  /** The nonce. */
  private Nonce nonce;

  /** The response mode. */
  private ResponseMode responseMode;

  /** The prompt. */
  private Prompt prompt;

  /** The maximum authentication age in seconds. */
  private Integer maxAge;

  /** The requested authentication context class references. */
  private List<String> acrValues;

  /** The login hint. */
  private String loginHint;

  /** The preferred languages of the user interface. */
  private List<LangTag> uiLocales;

  /** The requested claims. */
  private OIDCClaimsRequest claims;

  /** The user message of the Swedish OpenID Connect profile. */
  private UserMessage userMessage;

  /** The requested authentication provider of the Swedish OpenID Connect profile. */
  private String authnProvider;

  /** The original client ID of the Swedish OpenID Connect profile. */
  private String originalClientId;

  /** The original client token of the Swedish OpenID Connect profile. */
  private String originalClientToken;

  /** The sign request of Signature Extension for OpenID Connect. */
  private SignRequest signRequest;

  /** Other parameters, in the order they were added. */
  private final Map<String, Object> parameters = new LinkedHashMap<>();

  /** Whether PKCE is used. */
  private boolean pkce = true;

  /** Whether the application asks for a request object. */
  private boolean requestObject;

  /** The URI at which the request object is made available, or {@code null} to pass it by value. */
  private URI requestUri;

  /** Whether the request object is encrypted. */
  private boolean encryptRequestObject;

  /** Whether the request object is signed, or {@code null} to follow the registration. */
  private Boolean signRequestObject;

  /** The lifetime of the request object. */
  private Duration requestObjectLifetime;

  /** How the browser sends the request, or {@code null} for the default. */
  private UserAgentObject.Method method;

  /**
   * Creates a builder with no settings.
   */
  public AuthenticationRequestBuilder() {
  }

  /**
   * Creates a builder with the settings of another builder.
   *
   * @param other the other builder
   * @return a new builder
   */
  public static @NonNull AuthenticationRequestBuilder from(final @NonNull AuthenticationRequestBuilder other) {
    Objects.requireNonNull(other, "other must not be null");
    final AuthenticationRequestBuilder builder = new AuthenticationRequestBuilder();
    builder.copyKeys(other);
    builder.providerMetadata = other.providerMetadata;
    builder.issuer = other.issuer;
    builder.authorizationEndpoint = other.authorizationEndpoint;
    builder.providerKeys = other.providerKeys;
    builder.clientId = other.clientId;
    builder.redirectUri = other.redirectUri;
    builder.clientMetadata = other.clientMetadata;
    builder.clockSettings = other.clockSettings;
    builder.scope = other.scope;
    builder.state = other.state;
    builder.nonce = other.nonce;
    builder.responseMode = other.responseMode;
    builder.prompt = other.prompt;
    builder.maxAge = other.maxAge;
    builder.acrValues = other.acrValues;
    builder.loginHint = other.loginHint;
    builder.uiLocales = other.uiLocales;
    builder.claims = other.claims;
    builder.userMessage = other.userMessage;
    builder.authnProvider = other.authnProvider;
    builder.originalClientId = other.originalClientId;
    builder.originalClientToken = other.originalClientToken;
    builder.signRequest = other.signRequest;
    builder.parameters.putAll(other.parameters);
    builder.pkce = other.pkce;
    builder.requestObject = other.requestObject;
    builder.requestUri = other.requestUri;
    builder.encryptRequestObject = other.encryptRequestObject;
    builder.signRequestObject = other.signRequestObject;
    builder.requestObjectLifetime = other.requestObjectLifetime;
    builder.method = other.method;
    return builder;
  }

  /** {@inheritDoc} */
  @Override
  protected @NonNull AuthenticationRequestBuilder self() {
    return this;
  }

  /**
   * Sets the OpenID Provider's metadata. It gives the issuer and the authorization endpoint, unless they are set with
   * their own methods, and what the OpenID Provider supports, which the request is checked against and the algorithms
   * of the request object are chosen from. Without metadata, the request is not checked against what the OpenID
   * Provider supports.
   *
   * @param providerMetadata the metadata, or {@code null}
   * @return this builder
   */
  public @NonNull AuthenticationRequestBuilder providerMetadata(
      final @Nullable OIDCProviderMetadata providerMetadata) {
    this.providerMetadata = providerMetadata;
    return this;
  }

  /**
   * Sets the OpenID Provider's issuer. It is required unless the metadata is given and overrides the issuer of the
   * metadata. It must be an Issuer Identifier, OpenID Connect Core 1.0, Section 1.2, which is an {@code https} URL with
   * a host, and with no query or fragment.
   *
   * @param issuer the issuer, or {@code null} for the issuer of the metadata
   * @return this builder
   * @throws IllegalArgumentException if the issuer is not an Issuer Identifier
   */
  public @NonNull AuthenticationRequestBuilder issuer(final @Nullable String issuer) throws IllegalArgumentException {
    if (issuer != null) {
      final URI uri;
      try {
        uri = new URI(issuer);
      }
      catch (final URISyntaxException e) {
        throw new IllegalArgumentException("The issuer %s is not a valid URL".formatted(issuer), e);
      }
      if (!"https".equals(uri.getScheme()) || uri.getHost() == null || uri.getRawQuery() != null
          || uri.getRawFragment() != null) {
        throw new IllegalArgumentException(
            "The issuer %s must be an https URL with a host, and with no query or fragment".formatted(issuer));
      }
    }
    this.issuer = issuer;
    return this;
  }

  /**
   * Sets the OpenID Provider's authorization endpoint. It is required unless the metadata is given and overrides the
   * endpoint of the metadata.
   *
   * @param authorizationEndpoint the endpoint, or {@code null} for the endpoint of the metadata
   * @return this builder
   */
  public @NonNull AuthenticationRequestBuilder authorizationEndpoint(final @Nullable URI authorizationEndpoint) {
    this.authorizationEndpoint = authorizationEndpoint;
    return this;
  }

  /**
   * Sets the OpenID Provider's public keys, which are needed to encrypt the request object.
   *
   * @param providerKeys the keys, or {@code null}
   * @return this builder
   */
  public @NonNull AuthenticationRequestBuilder providerKeys(final @Nullable JWKSet providerKeys) {
    this.providerKeys = providerKeys;
    return this;
  }

  /**
   * Sets the client ID. It is required.
   *
   * @param clientId the client ID
   * @return this builder
   */
  public @NonNull AuthenticationRequestBuilder clientId(final @Nullable String clientId) {
    this.clientId = clientId;
    return this;
  }

  /**
   * Sets the redirect URI. It is required.
   *
   * @param redirectUri the redirect URI
   * @return this builder
   */
  public @NonNull AuthenticationRequestBuilder redirectUri(final @Nullable URI redirectUri) {
    this.redirectUri = redirectUri;
    return this;
  }

  /**
   * Sets the Relying Party's metadata, from which the registered algorithms for the request object are taken.
   *
   * @param clientMetadata the metadata, or {@code null}
   * @return this builder
   */
  public @NonNull AuthenticationRequestBuilder clientMetadata(final @Nullable OIDCClientMetadata clientMetadata) {
    this.clientMetadata = clientMetadata;
    return this;
  }

  /**
   * Sets the clock settings, whose clock gives the time of the request and {@code iat} of the request object.
   *
   * @param clockSettings the clock settings, or {@code null} for {@link ClockSettings#defaults()}
   * @return this builder
   */
  public @NonNull AuthenticationRequestBuilder clockSettings(final @Nullable ClockSettings clockSettings) {
    this.clockSettings = clockSettings;
    return this;
  }

  /**
   * Sets the scope. {@code openid} is always included, as the first value.
   *
   * @param scope the scope, or {@code null} for {@code openid}
   * @return this builder
   */
  public @NonNull AuthenticationRequestBuilder scope(final @Nullable Scope scope) {
    this.scope = scope != null ? new Scope(scope) : null;
    return this;
  }

  /**
   * Sets the scope from its values, for example, {@code scope("profile", "email")}. {@code openid} is always included,
   * as the first value.
   *
   * @param scope the values of the scope, or {@code null} for {@code openid}
   * @return this builder
   * @throws IllegalArgumentException if a value is {@code null} or empty
   */
  public @NonNull AuthenticationRequestBuilder scope(final @NonNull String @Nullable ... scope)
      throws IllegalArgumentException {
    this.scope = scope != null ? new Scope(scope) : null;
    return this;
  }

  /**
   * Sets the {@code state}.
   *
   * @param state the state, or {@code null} to create one
   * @return this builder
   */
  public @NonNull AuthenticationRequestBuilder state(final @Nullable State state) {
    this.state = state;
    return this;
  }

  /**
   * Sets the {@code nonce}.
   *
   * @param nonce the nonce, or {@code null} to create one
   * @return this builder
   */
  public @NonNull AuthenticationRequestBuilder nonce(final @Nullable Nonce nonce) {
    this.nonce = nonce;
    return this;
  }

  /**
   * Sets the response mode. When the OpenID Provider lists the response modes it supports, it must be one of them.
   *
   * @param responseMode the response mode, or {@code null} for the default, {@code query}
   * @return this builder
   */
  public @NonNull AuthenticationRequestBuilder responseMode(final @Nullable ResponseMode responseMode) {
    this.responseMode = responseMode;
    return this;
  }

  /**
   * Sets the {@code prompt}.
   *
   * @param prompt the prompt, or {@code null}
   * @return this builder
   */
  public @NonNull AuthenticationRequestBuilder prompt(final @Nullable Prompt prompt) {
    this.prompt = prompt;
    return this;
  }

  /**
   * Sets the {@code prompt} from its values, for example, {@code prompt(Prompt.Type.LOGIN, Prompt.Type.CONSENT)}.
   *
   * @param prompt the values of the prompt, or {@code null}
   * @return this builder
   * @throws IllegalArgumentException if a value is {@code null}
   */
  public @NonNull AuthenticationRequestBuilder prompt(final Prompt.@NonNull Type @Nullable ... prompt)
      throws IllegalArgumentException {
    if (prompt != null && Arrays.asList(prompt).contains(null)) {
      throw new IllegalArgumentException("The values of the prompt must not be null");
    }
    this.prompt = prompt != null ? new Prompt(prompt) : null;
    return this;
  }

  /**
   * Sets {@code max_age}, the maximum time in seconds since the user was last authenticated.
   *
   * @param maxAge the time in seconds, or {@code null}
   * @return this builder
   * @throws IllegalArgumentException if the time is negative
   */
  public @NonNull AuthenticationRequestBuilder maxAge(final @Nullable Integer maxAge)
      throws IllegalArgumentException {
    if (maxAge != null && maxAge < 0) {
      throw new IllegalArgumentException("maxAge must not be negative");
    }
    this.maxAge = maxAge;
    return this;
  }

  /**
   * Sets {@code acr_values}, the requested authentication context class references.
   *
   * @param acrValues the references in order of preference, or {@code null}
   * @return this builder
   */
  public @NonNull AuthenticationRequestBuilder acrValues(final @Nullable List<String> acrValues) {
    this.acrValues = acrValues != null ? List.copyOf(acrValues) : null;
    return this;
  }

  /**
   * Sets {@code acr_values}, the requested authentication context class references, from its values.
   *
   * @param acrValues the references in order of preference, or {@code null}
   * @return this builder
   */
  public @NonNull AuthenticationRequestBuilder acrValues(final @NonNull String @Nullable ... acrValues) {
    return this.acrValues(acrValues != null ? Arrays.asList(acrValues) : null);
  }

  /**
   * Sets {@code login_hint}.
   *
   * @param loginHint the hint, or {@code null}
   * @return this builder
   */
  public @NonNull AuthenticationRequestBuilder loginHint(final @Nullable String loginHint) {
    this.loginHint = loginHint;
    return this;
  }

  /**
   * Sets {@code ui_locales}, the preferred languages of the user interface.
   *
   * @param uiLocales the languages in order of preference, or {@code null}
   * @return this builder
   */
  public @NonNull AuthenticationRequestBuilder uiLocales(final @Nullable List<LangTag> uiLocales) {
    this.uiLocales = uiLocales != null ? List.copyOf(uiLocales) : null;
    return this;
  }

  /**
   * Sets {@code ui_locales}, the preferred languages of the user interface, from its values.
   *
   * @param uiLocales the languages in order of preference, or {@code null}
   * @return this builder
   */
  public @NonNull AuthenticationRequestBuilder uiLocales(final @NonNull LangTag @Nullable ... uiLocales) {
    return this.uiLocales(uiLocales != null ? Arrays.asList(uiLocales) : null);
  }

  /**
   * Sets {@code claims}, the requested claims, OpenID Connect Core 1.0, Section 5.5. The Nimbus classes build the
   * request, for example, an essential {@code auth_time} and an essential {@code acr} with one of two values in the ID
   * token, and {@code email} from the user info endpoint:
   *
   * <pre>{@code
   * final OIDCClaimsRequest claims = new OIDCClaimsRequest()
   *     .withIDTokenClaimsRequest(new ClaimsSetRequest()
   *         .add(new ClaimsSetRequest.Entry("auth_time").withClaimRequirement(ClaimRequirement.ESSENTIAL))
   *         .add(new ClaimsSetRequest.Entry("acr")
   *             .withClaimRequirement(ClaimRequirement.ESSENTIAL)
   *             .withValues(List.of("http://id.elegnamnden.se/loa/1.0/loa3",
   *                 "http://id.elegnamnden.se/loa/1.0/loa4"))))
   *     .withUserInfoClaimsRequest(new ClaimsSetRequest()
   *         .add("email"));
   * }</pre>
   *
   * @param claims the requested claims, or {@code null}
   * @return this builder
   */
  public @NonNull AuthenticationRequestBuilder claims(final @Nullable OIDCClaimsRequest claims) {
    this.claims = claims;
    return this;
  }

  /**
   * Sets the user message, {@code https://id.oidc.se/param/userMessage}, of the Swedish OpenID Connect profile.
   *
   * @param userMessage the user message, or {@code null}
   * @return this builder
   */
  public @NonNull AuthenticationRequestBuilder userMessage(final @Nullable UserMessage userMessage) {
    this.userMessage = userMessage;
    return this;
  }

  /**
   * Sets the requested authentication provider, {@code https://id.oidc.se/param/authnProvider}, of the Swedish
   * OpenID Connect profile.
   *
   * @param authnProvider the authentication provider, or {@code null}
   * @return this builder
   */
  public @NonNull AuthenticationRequestBuilder authnProvider(final @Nullable String authnProvider) {
    this.authnProvider = authnProvider;
    return this;
  }

  /**
   * Sets the original client ID, {@code https://id.oidc.se/param/originalClientId}, of the Swedish OpenID Connect
   * profile.
   *
   * @param originalClientId the original client ID, or {@code null}
   * @return this builder
   */
  public @NonNull AuthenticationRequestBuilder originalClientId(final @Nullable String originalClientId) {
    this.originalClientId = originalClientId;
    return this;
  }

  /**
   * Sets the original client token, {@code https://id.oidc.se/param/originalClientToken}, of the Swedish OpenID
   * Connect profile.
   *
   * @param originalClientToken the Base64-encoded token, or {@code null}
   * @return this builder
   */
  public @NonNull AuthenticationRequestBuilder originalClientToken(final @Nullable String originalClientToken) {
    this.originalClientToken = originalClientToken;
    return this;
  }

  /**
   * Sets the sign request, {@code https://id.oidc.se/param/signRequest}, of Signature Extension for OpenID Connect.
   * When a request object is used, the sign request is a member of it. Otherwise, it is sent as a parameter whose
   * value is a JWT with the members of the sign request and the claims {@code iss}, {@code aud}, {@code iat},
   * {@code exp}, and {@code jti}, signed as a request object is, and not encrypted. The scope and the prompt that the
   * specification requires are not added by the builder.
   *
   * @param signRequest the sign request, or {@code null}
   * @return this builder
   */
  public @NonNull AuthenticationRequestBuilder signRequest(final @Nullable SignRequest signRequest) {
    this.signRequest = signRequest;
    return this;
  }

  /**
   * Sets a parameter that has no method of its own. The value is a string, a number, a boolean, a list, or a map, and
   * lists and maps hold such values. A value that is not a string is sent as JSON, as a string in the request and with
   * its JSON value in a request object.
   *
   * @param name the name of the parameter
   * @param value the value, or {@code null} to remove the parameter
   * @return this builder
   * @throws IllegalArgumentException if the parameter is set with a method of its own or by the builder, or the value
   *     is of another type
   */
  public @NonNull AuthenticationRequestBuilder parameter(final @NonNull String name, final @Nullable Object value)
      throws IllegalArgumentException {
    Objects.requireNonNull(name, "name must not be null");
    if (DEFINED_PARAMETERS.contains(name)) {
      throw new IllegalArgumentException("The parameter %s is set with a method of its own or by the builder"
          .formatted(name));
    }
    if (value == null) {
      this.parameters.remove(name);
      return this;
    }
    if (!isJsonValue(value)) {
      throw new IllegalArgumentException("The value of the parameter %s must be a string, a number, a boolean, a "
          .formatted(name) + "list, or a map, and lists and maps must hold such values");
    }
    this.parameters.put(name, value);
    return this;
  }

  /**
   * Sets whether PKCE is used. It is used by default.
   *
   * @param pkce whether PKCE is used
   * @return this builder
   */
  public @NonNull AuthenticationRequestBuilder pkce(final boolean pkce) {
    this.pkce = pkce;
    return this;
  }

  /**
   * Sets whether the parameters are sent in a request object. A request object is also used when a
   * {@code request_uri} is given, when encryption is asked for, and when the OpenID Provider requires it. Whether it is
   * signed is set with {@link #signRequestObject(boolean)}.
   *
   * @param requestObject whether a request object is used
   * @return this builder
   */
  public @NonNull AuthenticationRequestBuilder requestObject(final boolean requestObject) {
    this.requestObject = requestObject;
    return this;
  }

  /**
   * Sets whether a request object is signed. By default it is signed, unless the Relying Party has registered
   * {@code none} in {@code request_object_signing_alg}. An unsigned request object has the algorithm {@code none},
   * OpenID Connect Core 1.0, Section 6.1. It cannot be used when the OpenID Provider requires a signed request object
   * or a sign request is set.
   *
   * @param signRequestObject whether the request object is signed
   * @return this builder
   */
  public @NonNull AuthenticationRequestBuilder signRequestObject(final boolean signRequestObject) {
    this.signRequestObject = signRequestObject;
    return this;
  }

  /**
   * Sets the {@code request_uri}, at which the application makes the request object available, so that the request
   * object is passed by reference.
   *
   * @param requestUri the URI, or {@code null} to pass the request object by value
   * @return this builder
   */
  public @NonNull AuthenticationRequestBuilder requestUri(final @Nullable URI requestUri) {
    this.requestUri = requestUri;
    return this;
  }

  /**
   * Sets whether the request object is encrypted to the OpenID Provider. If the OpenID Provider's keys and metadata
   * do not allow it, the request object is sent signed only.
   *
   * @param encryptRequestObject whether the request object is encrypted
   * @return this builder
   */
  public @NonNull AuthenticationRequestBuilder encryptRequestObject(final boolean encryptRequestObject) {
    this.encryptRequestObject = encryptRequestObject;
    return this;
  }

  /**
   * Sets the lifetime of the request object, which is also the lifetime of a sign request sent as a parameter.
   *
   * @param requestObjectLifetime the lifetime, or {@code null} for {@link #DEFAULT_REQUEST_OBJECT_LIFETIME}
   * @return this builder
   * @throws IllegalArgumentException if the lifetime is zero or negative
   */
  public @NonNull AuthenticationRequestBuilder requestObjectLifetime(final @Nullable Duration requestObjectLifetime)
      throws IllegalArgumentException {
    if (requestObjectLifetime != null && (requestObjectLifetime.isZero() || requestObjectLifetime.isNegative())) {
      throw new IllegalArgumentException("The request object lifetime must be positive");
    }
    this.requestObjectLifetime = requestObjectLifetime;
    return this;
  }

  /**
   * Sets how the browser sends the request, with a redirect ({@code GET}) or a form that is posted ({@code POST}).
   * Signature Extension for OpenID Connect recommends {@code POST} when a sign request is sent.
   *
   * @param method the method, or {@code null} for {@code GET}, or {@code POST} when a request object is used
   * @return this builder
   */
  public @NonNull AuthenticationRequestBuilder method(final UserAgentObject.@Nullable Method method) {
    this.method = method;
    return this;
  }

  /**
   * Builds the authentication request.
   *
   * @return the request ready to be sent, with what the Relying Party saves until the response arrives
   * @throws IllegalStateException if a required setting is missing, if the OpenID Provider does not support what the
   *     request needs, or if the keys for a request object or a sign request are missing or given in more than one
   *     way
   * @throws KeySelectionException if no algorithm and key can sign the request object or the sign request
   * @throws JOSEException if the signing or the encryption fails
   */
  public @NonNull AuthenticationRequestContext build()
      throws IllegalStateException, KeySelectionException, JOSEException {
    if (this.clientId == null || this.redirectUri == null) {
      throw new IllegalStateException("clientId and redirectUri are required for the authentication request");
    }
    final OIDCProviderMetadata op = this.providerMetadata;
    final String issuer = this.issuer != null ? this.issuer : op != null ? op.getIssuer().getValue() : null;
    if (issuer == null) {
      throw new IllegalStateException("The issuer or the metadata of the OpenID Provider is required for the "
          + "authentication request");
    }
    final URI endpoint = this.authorizationEndpoint != null
        ? this.authorizationEndpoint
        : op != null ? op.getAuthorizationEndpointURI() : null;
    if (endpoint == null) {
      throw new IllegalStateException("No authorization endpoint of %s is given".formatted(issuer));
    }
    if (op != null && op.requiresPushedAuthorizationRequests()) {
      throw new IllegalStateException(
          "%s requires pushed authorization requests, which are not supported".formatted(issuer));
    }
    if (op != null && this.responseMode != null && op.getResponseModes() != null
        && !op.getResponseModes().contains(this.responseMode)) {
      throw new IllegalStateException("%s does not support the response mode %s".formatted(issuer, this.responseMode));
    }
    final Scope scopes = new Scope(OIDCScopeValue.OPENID);
    if (this.scope != null) {
      scopes.addAll(this.scope);
    }
    final State st = this.state != null ? this.state : new State();
    final Nonce no = this.nonce != null ? this.nonce : new Nonce();
    final CodeVerifier verifier = this.codeVerifier(issuer);
    final Instant now = this.now();

    final AuthenticationRequest.Builder builder =
        new AuthenticationRequest.Builder(ResponseType.CODE, scopes, new ClientID(this.clientId), this.redirectUri)
            .endpointURI(endpoint)
            .state(st)
            .nonce(no)
            .responseMode(this.responseMode)
            .prompt(this.prompt)
            .loginHint(this.loginHint)
            .uiLocales(this.uiLocales)
            .acrValues(this.acrValues != null ? this.acrValues.stream().map(ACR::new).toList() : null)
            .claims(this.claims);
    if (this.maxAge != null) {
      builder.maxAge(this.maxAge);
    }
    if (verifier != null) {
      builder.codeChallenge(verifier, CodeChallengeMethod.S256);
    }
    this.extensionParameters().forEach((name, value) ->
        builder.customParameter(name, value instanceof final String s ? s : JSONValue.toJSONString(value)));

    final boolean useRequestObject = this.requestObject || this.requestUri != null || this.encryptRequestObject
        || op != null && op.requiresSignedRequestObject();
    if (!useRequestObject) {
      if (this.signRequest != null) {
        builder.customParameter(ParameterConstants.SIGN_REQUEST_PARAM_NAME, this.signRequestJwt(issuer).serialize());
      }
      final AuthenticationRequest request = builder.build();
      final UserAgentObject.Method m = this.method != null ? this.method : UserAgentObject.Method.GET;
      log.debug("Built an authentication request to {} for {} with state {}, sent with {}", issuer, this.clientId, st,
          m);
      return new AuthenticationRequestContext(new UserAgentObject(m, endpoint, request.toParameters()), request,
          new AuthenticationRequestState(request, new Issuer(issuer), verifier, now), null);
    }
    if (this.signRequest != null) {
      builder.customParameter(ParameterConstants.SIGN_REQUEST_PARAM_NAME,
          this.signRequest.toJSONObject().toJSONString());
    }
    final AuthenticationRequest request = builder.build();
    if (op != null && this.requestUri != null && !op.supportsRequestURIParam()) {
      throw new IllegalStateException("%s does not support request objects passed by reference".formatted(issuer));
    }
    if (op != null && this.requestUri == null && !op.supportsRequestParam()) {
      throw new IllegalStateException("%s does not support request objects passed by value".formatted(issuer));
    }
    final boolean unsigned = this.unsignedRequestObject();
    if (unsigned && op != null && op.requiresSignedRequestObject()) {
      throw new IllegalStateException("%s requires a signed request object".formatted(issuer));
    }
    if (unsigned && this.signRequest != null) {
      throw new IllegalStateException("A request object with a sign request must be signed");
    }
    final JWT jwt = this.requestObjectJwt(request, issuer, unsigned);
    final AuthenticationRequest.Builder outer = this.requestUri != null
        ? new AuthenticationRequest.Builder(this.requestUri, new ClientID(this.clientId))
        : new AuthenticationRequest.Builder(jwt, new ClientID(this.clientId));
    final AuthenticationRequest withRequestObject = outer
        .endpointURI(endpoint)
        .responseType(ResponseType.CODE)
        .scope(scopes)
        .build();
    final UserAgentObject.Method m = this.method != null ? this.method : UserAgentObject.Method.POST;
    log.debug("Built an authentication request to {} for {} with state {} and a request object passed by {}, sent "
        + "with {}", issuer, this.clientId, st, this.requestUri != null ? "reference" : "value", m);
    return new AuthenticationRequestContext(new UserAgentObject(m, endpoint, withRequestObject.toParameters()),
        withRequestObject, new AuthenticationRequestState(request, new Issuer(issuer), verifier, now),
        jwt);
  }

  /**
   * Creates the PKCE code verifier, if PKCE is used. It is used with {@code S256} unless the OpenID Provider's metadata
   * lists code challenge methods without {@code S256}.
   *
   * @param issuer the OpenID Provider's issuer, for log entries
   * @return the code verifier, or {@code null} if PKCE is not used
   */
  private @Nullable CodeVerifier codeVerifier(final @NonNull String issuer) {
    if (!this.pkce) {
      return null;
    }
    final List<CodeChallengeMethod> methods =
        this.providerMetadata != null ? this.providerMetadata.getCodeChallengeMethods() : null;
    if (methods != null && !methods.contains(CodeChallengeMethod.S256)) {
      log.debug("PKCE is not used for {}, which does not support S256", issuer);
      return null;
    }
    return new CodeVerifier();
  }

  /**
   * Gives the parameters of the Swedish OpenID Connect profile and the other parameters, with their JSON values.
   *
   * @return the parameters
   */
  private @NonNull Map<String, Object> extensionParameters() {
    final Map<String, Object> result = new LinkedHashMap<>();
    if (this.userMessage != null) {
      result.put(ParameterConstants.USER_MESSAGE_PARAM_NAME, this.userMessage.toJSONObject());
    }
    if (this.authnProvider != null) {
      result.put(ParameterConstants.REQUESTED_PROVIDER_PARAM_NAME, this.authnProvider);
    }
    if (this.originalClientId != null) {
      result.put(ParameterConstants.ORIGINAL_CLIENT_ID_PARAM_NAME, this.originalClientId);
    }
    if (this.originalClientToken != null) {
      result.put(ParameterConstants.ORIGINAL_CLIENT_TOKEN_PARAM_NAME, this.originalClientToken);
    }
    result.putAll(this.parameters);
    return result;
  }

  /**
   * Makes the request object, signed unless it is to be unsigned, and, if asked for and possible, encrypted.
   *
   * @param request the request with all parameters
   * @param issuer the OpenID Provider's issuer
   * @param unsigned whether the request object is unsigned
   * @return the request object
   * @throws IllegalStateException if the keys are missing or given in more than one way
   * @throws KeySelectionException if no algorithm and key can sign the request object or the sign request
   * @throws JOSEException if the signing or the encryption fails
   */
  private @NonNull JWT requestObjectJwt(final @NonNull AuthenticationRequest request, final @NonNull String issuer,
      final boolean unsigned) throws IllegalStateException, KeySelectionException, JOSEException {
    final JWTClaimsSet.Builder claimsBuilder = this.jwtClaims(new JWTClaimsSet.Builder(request.toJWTClaimsSet()),
        issuer);
    if (this.claims != null) {
      claimsBuilder.claim("claims", this.claims.toJSONObject());
    }
    this.extensionParameters().forEach(claimsBuilder::claim);
    if (this.signRequest != null) {
      claimsBuilder.claim(ParameterConstants.SIGN_REQUEST_PARAM_NAME, this.signRequest.toJSONObject());
    }
    final JWTClaimsSet claimsSet = claimsBuilder.build();

    final OIDCProviderMetadata op = this.providerMetadata;
    final Map<String, Object> peerMetadata = op != null ? op.toJSONObject() : null;
    if (unsigned && !this.encryptRequestObject) {
      return new PlainJWT(new PlainHeader.Builder().type(REQUEST_OBJECT_TYPE).build(), claimsSet);
    }
    final ApplicationKeys keys = this.requireApplicationKeys(LABEL);
    final SignedJWT signed = unsigned
        ? null
        : keys.sign(claimsSet, REQUEST_OBJECT_TYPE, this.signing(LABEL, issuer, peerMetadata));
    if (signed != null && !this.encryptRequestObject) {
      return signed;
    }
    final EncryptionRequirements encryption = new EncryptionRequirements(LABEL,
        this.clientMetadata != null ? this.clientMetadata.getRequestObjectJWEAlg() : null,
        this.clientMetadata != null ? this.clientMetadata.getRequestObjectJWEEnc() : null, false,
        op != null ? op.getRequestObjectJWEAlgs() : null, op != null ? op.getRequestObjectJWEEncs() : null,
        EncryptionMethod.A128CBC_HS256, peerMetadata, this.clientId, issuer);
    final JWKSet opKeys = this.providerKeys != null ? this.providerKeys : new JWKSet();
    if (signed == null) {
      final EncryptedJWT encrypted = keys.encryptIfPossible(claimsSet, encryption, opKeys);
      return encrypted != null
          ? encrypted
          : new PlainJWT(new PlainHeader.Builder().type(REQUEST_OBJECT_TYPE).build(), claimsSet);
    }
    final JWEObject jwe = keys.encryptIfPossible(signed, encryption, opKeys);
    if (jwe == null) {
      return signed;
    }
    try {
      return EncryptedJWT.parse(jwe.serialize());
    }
    catch (final java.text.ParseException e) {
      throw new IllegalStateException("The encrypted request object cannot be read back", e);
    }
  }


  /**
   * Tells whether the request object is unsigned, as set with {@link #signRequestObject(boolean)} or registered as
   * {@code none} in {@code request_object_signing_alg}.
   *
   * @return whether the request object is unsigned
   * @throws IllegalStateException if the setting and the registration contradict each other
   */
  private boolean unsignedRequestObject() throws IllegalStateException {
    final JWSAlgorithm registered = this.clientMetadata != null ? this.clientMetadata.getRequestObjectJWSAlg() : null;
    final boolean registeredNone = registered != null && Algorithm.NONE.getName().equals(registered.getName());
    if (Boolean.FALSE.equals(this.signRequestObject) && registered != null && !registeredNone) {
      throw new IllegalStateException("The request object is not to be signed, but the Relying Party has registered "
          + "%s in request_object_signing_alg".formatted(registered));
    }
    if (Boolean.TRUE.equals(this.signRequestObject) && registeredNone) {
      throw new IllegalStateException("The request object is to be signed, but the Relying Party has registered none "
          + "in request_object_signing_alg");
    }
    return Boolean.FALSE.equals(this.signRequestObject) || registeredNone;
  }

  /**
   * Makes the JWT of a sign request that is sent as a parameter, Signature Extension for OpenID Connect, Section
   * 3.1.1.1. It is signed as a request object is.
   *
   * @param issuer the OpenID Provider's issuer
   * @return the signed JWT
   * @throws IllegalStateException if the keys are missing or given in more than one way
   * @throws KeySelectionException if no algorithm and key can sign the JWT
   * @throws JOSEException if the signing fails
   */
  private @NonNull SignedJWT signRequestJwt(final @NonNull String issuer)
      throws IllegalStateException, KeySelectionException, JOSEException {
    final ApplicationKeys keys = this.requireApplicationKeys(SIGN_REQUEST_LABEL);
    final JWTClaimsSet.Builder claimsBuilder = new JWTClaimsSet.Builder();
    Objects.requireNonNull(this.signRequest, "signRequest must not be null").toJSONObject()
        .forEach(claimsBuilder::claim);
    final JWTClaimsSet claimsSet = this.jwtClaims(claimsBuilder, issuer).build();
    return keys.sign(claimsSet, JOSEObjectType.JWT,
        this.signing(SIGN_REQUEST_LABEL, issuer,
            this.providerMetadata != null ? this.providerMetadata.toJSONObject() : null));
  }

  /**
   * Adds the claims {@code iss}, {@code aud}, {@code iat}, {@code exp}, and {@code jti} of a JWT sent to the OpenID
   * Provider.
   *
   * @param claimsBuilder the builder of the claims
   * @param issuer the OpenID Provider's issuer
   * @return the builder of the claims
   */
  private JWTClaimsSet.@NonNull Builder jwtClaims(final JWTClaimsSet.@NonNull Builder claimsBuilder,
      final @NonNull String issuer) {
    final Instant now = this.now();
    return claimsBuilder
        .issuer(this.clientId)
        .audience(issuer)
        .issueTime(Date.from(now))
        .expirationTime(Date.from(now.plus(this.requestObjectLifetime != null
            ? this.requestObjectLifetime
            : DEFAULT_REQUEST_OBJECT_LIFETIME)))
        .jwtID(new Identifier().getValue());
  }

  /**
   * Gives the current time of the clock settings.
   *
   * @return the current time
   */
  private @NonNull Instant now() {
    return (this.clockSettings != null ? this.clockSettings : ClockSettings.defaults()).clock().instant();
  }

  /**
   * Gives the requirements for signing a JWT sent to the OpenID Provider. The algorithm the Relying Party has
   * registered in {@code request_object_signing_alg}, unless it is {@code none}, is binding, and otherwise one of the
   * OpenID Provider's {@code request_object_signing_alg_values_supported} is used.
   *
   * @param label the type of JWT, for log entries and messages
   * @param issuer the OpenID Provider's issuer
   * @param peerMetadata the OpenID Provider's metadata, or {@code null}
   * @return the requirements
   */
  private @NonNull SigningRequirements signing(final @NonNull String label, final @NonNull String issuer,
      final @Nullable Map<String, Object> peerMetadata) {
    final JWSAlgorithm requestObjectAlgorithm =
        this.clientMetadata != null ? this.clientMetadata.getRequestObjectJWSAlg() : null;
    final JWSAlgorithm registered = requestObjectAlgorithm != null
        && !Algorithm.NONE.getName().equals(requestObjectAlgorithm.getName()) ? requestObjectAlgorithm : null;
    return new SigningRequirements(label, registered, registered != null,
        this.providerMetadata != null ? this.providerMetadata.getRequestObjectJWSAlgs() : null, null, peerMetadata,
        this.clientId, issuer);
  }

}
