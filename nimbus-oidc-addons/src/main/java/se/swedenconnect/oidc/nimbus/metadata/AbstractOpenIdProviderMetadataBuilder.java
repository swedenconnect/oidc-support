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
package se.swedenconnect.oidc.nimbus.metadata;

import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.langtag.LangTag;
import com.nimbusds.oauth2.sdk.GrantType;
import com.nimbusds.oauth2.sdk.ResponseMode;
import com.nimbusds.oauth2.sdk.ResponseType;
import com.nimbusds.oauth2.sdk.Scope;
import com.nimbusds.oauth2.sdk.auth.ClientAuthenticationMethod;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.pkce.CodeChallengeMethod;
import com.nimbusds.openid.connect.sdk.SubjectType;
import com.nimbusds.openid.connect.sdk.claims.ACR;
import com.nimbusds.openid.connect.sdk.federation.registration.ClientRegistrationType;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.oidc.nimbus.claims.ParameterConstants;

import java.net.URI;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Base class for builders of OpenID Provider metadata.
 * <p>
 * The builder has methods for the parameters of OpenID Connect Discovery 1.0, Section 3, for {@code
 * end_session_endpoint}, defined by OpenID Connect RP-Initiated Logout 1.0, Section 2.1, for {@code
 * code_challenge_methods_supported}, defined by RFC 8414, Section 2, for {@code client_registration_types_supported}
 * and {@code federation_registration_endpoint}, defined by OpenID Federation 1.0, Section 5.1.3, and for the discovery
 * parameters of Authentication Request Parameter Extensions for the Swedish OpenID Connect Profile. Other parameters
 * are set with {@link #parameter(String, Object)}.
 * </p>
 *
 * @param <B> the type of the builder
 * @param <T> the type of the built metadata object
 * @author Martin Lindström
 */
public abstract class AbstractOpenIdProviderMetadataBuilder<B extends AbstractOpenIdProviderMetadataBuilder<B, T>, T>
    extends AbstractMetadataBuilder<B, T> {

  /**
   * Default constructor.
   */
  protected AbstractOpenIdProviderMetadataBuilder() {
  }

  /**
   * Constructor setting the parameters of the given metadata. The values are copied, and a {@code null} value is
   * ignored.
   *
   * @param metadata the metadata, with parameter names as keys and JSON values (string, number, boolean, list, or
   *     map) as values
   */
  protected AbstractOpenIdProviderMetadataBuilder(final @NonNull Map<String, ?> metadata) {
    super(metadata);
  }

  /**
   * Copy constructor. The new builder gets a copy of the parameters of the given builder.
   *
   * @param builder the OpenID Provider metadata builder to copy
   */
  protected AbstractOpenIdProviderMetadataBuilder(final @NonNull AbstractOpenIdProviderMetadataBuilder<?, ?> builder) {
    super(builder);
  }

  /**
   * Sets {@code issuer}, defined by OpenID Connect Discovery 1.0, Section 3.
   *
   * @param issuer the issuer identifier of the OpenID Provider
   * @return this builder
   */
  public @NonNull B issuer(final @Nullable Issuer issuer) {
    return this.parameter("issuer", issuer != null ? issuer.getValue() : null);
  }

  /**
   * Sets {@code authorization_endpoint}, defined by OpenID Connect Discovery 1.0, Section 3.
   *
   * @param uri the endpoint URI
   * @return this builder
   */
  public @NonNull B authorizationEndpoint(final @Nullable URI uri) {
    return this.parameter("authorization_endpoint", toString(uri));
  }

  /**
   * Sets {@code token_endpoint}, defined by OpenID Connect Discovery 1.0, Section 3.
   *
   * @param uri the endpoint URI
   * @return this builder
   */
  public @NonNull B tokenEndpoint(final @Nullable URI uri) {
    return this.parameter("token_endpoint", toString(uri));
  }

  /**
   * Sets {@code userinfo_endpoint}, defined by OpenID Connect Discovery 1.0, Section 3.
   *
   * @param uri the endpoint URI
   * @return this builder
   */
  public @NonNull B userinfoEndpoint(final @Nullable URI uri) {
    return this.parameter("userinfo_endpoint", toString(uri));
  }

  /**
   * Sets {@code end_session_endpoint}, defined by OpenID Connect RP-Initiated Logout 1.0, Section 2.1.
   *
   * @param uri the endpoint URI
   * @return this builder
   */
  public @NonNull B endSessionEndpoint(final @Nullable URI uri) {
    return this.parameter("end_session_endpoint", toString(uri));
  }

  /**
   * Sets {@code federation_registration_endpoint}, defined by OpenID Federation 1.0, Section 5.1.3.
   *
   * @param uri the endpoint URI
   * @return this builder
   */
  public @NonNull B federationRegistrationEndpoint(final @Nullable URI uri) {
    return this.parameter("federation_registration_endpoint", toString(uri));
  }

  /**
   * Sets {@code client_registration_types_supported}, defined by OpenID Federation 1.0, Section 5.1.3.
   *
   * @param types the client registration types
   * @return this builder
   */
  public @NonNull B clientRegistrationTypesSupported(final @Nullable List<ClientRegistrationType> types) {
    return this.parameter("client_registration_types_supported", toList(types, ClientRegistrationType::getValue));
  }

  /**
   * Sets {@code scopes_supported}, defined by OpenID Connect Discovery 1.0, Section 3.
   *
   * @param scope the supported scope values
   * @return this builder
   */
  public @NonNull B scopesSupported(final @Nullable Scope scope) {
    return this.parameter("scopes_supported", scope == null ? null : scope.toStringList());
  }

  /**
   * Sets {@code claims_supported}, defined by OpenID Connect Discovery 1.0, Section 3.
   *
   * @param claims the supported claim names
   * @return this builder
   */
  public @NonNull B claimsSupported(final @Nullable List<String> claims) {
    return this.parameter("claims_supported", toList(claims, claim -> claim));
  }

  /**
   * Sets {@code response_types_supported}, defined by OpenID Connect Discovery 1.0, Section 3.
   *
   * @param responseTypes the supported response types
   * @return this builder
   */
  public @NonNull B responseTypesSupported(final @Nullable List<ResponseType> responseTypes) {
    return this.parameter("response_types_supported", toList(responseTypes, ResponseType::toString));
  }

  /**
   * Sets {@code response_modes_supported}, defined by OpenID Connect Discovery 1.0, Section 3.
   *
   * @param responseModes the supported response modes
   * @return this builder
   */
  public @NonNull B responseModesSupported(final @Nullable List<ResponseMode> responseModes) {
    return this.parameter("response_modes_supported", toList(responseModes, ResponseMode::getValue));
  }

  /**
   * Sets {@code grant_types_supported}, defined by OpenID Connect Discovery 1.0, Section 3.
   *
   * @param grantTypes the supported grant types
   * @return this builder
   */
  public @NonNull B grantTypesSupported(final @Nullable List<GrantType> grantTypes) {
    return this.parameter("grant_types_supported", toList(grantTypes, GrantType::getValue));
  }

  /**
   * Sets {@code acr_values_supported}, defined by OpenID Connect Discovery 1.0, Section 3.
   *
   * @param acrs the supported ACR values
   * @return this builder
   */
  public @NonNull B acrValuesSupported(final @Nullable List<ACR> acrs) {
    return this.parameter("acr_values_supported", toList(acrs, ACR::getValue));
  }

  /**
   * Sets {@code subject_types_supported}, defined by OpenID Connect Discovery 1.0, Section 3.
   *
   * @param subjectTypes the supported subject types
   * @return this builder
   */
  public @NonNull B subjectTypesSupported(final @Nullable List<SubjectType> subjectTypes) {
    return this.parameter("subject_types_supported", toList(subjectTypes, SubjectType::toString));
  }

  /**
   * Sets {@code token_endpoint_auth_methods_supported}, defined by OpenID Connect Discovery 1.0, Section 3.
   *
   * @param methods the supported client authentication methods
   * @return this builder
   */
  public @NonNull B tokenEndpointAuthMethodsSupported(final @Nullable List<ClientAuthenticationMethod> methods) {
    return this.parameter("token_endpoint_auth_methods_supported",
        toList(methods, ClientAuthenticationMethod::getValue));
  }

  /**
   * Sets {@code token_endpoint_auth_signing_alg_values_supported}, defined by OpenID Connect Discovery 1.0, Section 3.
   *
   * @param algorithms the supported algorithms
   * @return this builder
   */
  public @NonNull B tokenEndpointAuthSigningAlgValuesSupported(final @Nullable List<JWSAlgorithm> algorithms) {
    return this.parameter("token_endpoint_auth_signing_alg_values_supported",
        toList(algorithms, JWSAlgorithm::getName));
  }

  /**
   * Sets {@code id_token_signing_alg_values_supported}, defined by OpenID Connect Discovery 1.0, Section 3.
   *
   * @param algorithms the supported algorithms
   * @return this builder
   */
  public @NonNull B idTokenSigningAlgValuesSupported(final @Nullable List<JWSAlgorithm> algorithms) {
    return this.parameter("id_token_signing_alg_values_supported", toList(algorithms, JWSAlgorithm::getName));
  }

  /**
   * Sets {@code id_token_encryption_alg_values_supported}, defined by OpenID Connect Discovery 1.0, Section 3.
   *
   * @param algorithms the supported algorithms
   * @return this builder
   */
  public @NonNull B idTokenEncryptionAlgValuesSupported(final @Nullable List<JWEAlgorithm> algorithms) {
    return this.parameter("id_token_encryption_alg_values_supported", toList(algorithms, JWEAlgorithm::getName));
  }

  /**
   * Sets {@code id_token_encryption_enc_values_supported}, defined by OpenID Connect Discovery 1.0, Section 3.
   *
   * @param methods the supported encryption methods
   * @return this builder
   */
  public @NonNull B idTokenEncryptionEncValuesSupported(final @Nullable List<EncryptionMethod> methods) {
    return this.parameter("id_token_encryption_enc_values_supported", toList(methods, EncryptionMethod::getName));
  }

  /**
   * Sets {@code userinfo_signing_alg_values_supported}, defined by OpenID Connect Discovery 1.0, Section 3.
   *
   * @param algorithms the supported algorithms
   * @return this builder
   */
  public @NonNull B userinfoSigningAlgValuesSupported(final @Nullable List<JWSAlgorithm> algorithms) {
    return this.parameter("userinfo_signing_alg_values_supported", toList(algorithms, JWSAlgorithm::getName));
  }

  /**
   * Sets {@code userinfo_encryption_alg_values_supported}, defined by OpenID Connect Discovery 1.0, Section 3.
   *
   * @param algorithms the supported algorithms
   * @return this builder
   */
  public @NonNull B userinfoEncryptionAlgValuesSupported(final @Nullable List<JWEAlgorithm> algorithms) {
    return this.parameter("userinfo_encryption_alg_values_supported", toList(algorithms, JWEAlgorithm::getName));
  }

  /**
   * Sets {@code userinfo_encryption_enc_values_supported}, defined by OpenID Connect Discovery 1.0, Section 3.
   *
   * @param methods the supported encryption methods
   * @return this builder
   */
  public @NonNull B userinfoEncryptionEncValuesSupported(final @Nullable List<EncryptionMethod> methods) {
    return this.parameter("userinfo_encryption_enc_values_supported", toList(methods, EncryptionMethod::getName));
  }

  /**
   * Sets {@code request_object_signing_alg_values_supported}, defined by OpenID Connect Discovery 1.0, Section 3.
   *
   * @param algorithms the supported algorithms
   * @return this builder
   */
  public @NonNull B requestObjectSigningAlgValuesSupported(final @Nullable List<JWSAlgorithm> algorithms) {
    return this.parameter("request_object_signing_alg_values_supported", toList(algorithms, JWSAlgorithm::getName));
  }

  /**
   * Sets {@code request_object_encryption_alg_values_supported}, defined by OpenID Connect Discovery 1.0, Section 3.
   *
   * @param algorithms the supported algorithms
   * @return this builder
   */
  public @NonNull B requestObjectEncryptionAlgValuesSupported(final @Nullable List<JWEAlgorithm> algorithms) {
    return this.parameter("request_object_encryption_alg_values_supported", toList(algorithms, JWEAlgorithm::getName));
  }

  /**
   * Sets {@code request_object_encryption_enc_values_supported}, defined by OpenID Connect Discovery 1.0, Section 3.
   *
   * @param methods the supported encryption methods
   * @return this builder
   */
  public @NonNull B requestObjectEncryptionEncValuesSupported(final @Nullable List<EncryptionMethod> methods) {
    return this.parameter("request_object_encryption_enc_values_supported", toList(methods, EncryptionMethod::getName));
  }

  /**
   * Sets {@code code_challenge_methods_supported}, defined by RFC 8414, Section 2.
   *
   * @param methods the supported code challenge methods
   * @return this builder
   */
  public @NonNull B codeChallengeMethodsSupported(final @Nullable List<CodeChallengeMethod> methods) {
    return this.parameter("code_challenge_methods_supported", toList(methods, CodeChallengeMethod::getValue));
  }

  /**
   * Sets {@code claims_parameter_supported}, defined by OpenID Connect Discovery 1.0, Section 3.
   *
   * @param supported whether the {@code claims} parameter is supported
   * @return this builder
   */
  public @NonNull B claimsParameterSupported(final @Nullable Boolean supported) {
    return this.parameter("claims_parameter_supported", supported);
  }

  /**
   * Sets {@code request_parameter_supported}, defined by OpenID Connect Discovery 1.0, Section 3.
   *
   * @param supported whether the {@code request} parameter is supported
   * @return this builder
   */
  public @NonNull B requestParameterSupported(final @Nullable Boolean supported) {
    return this.parameter("request_parameter_supported", supported);
  }

  /**
   * Sets {@code request_uri_parameter_supported}, defined by OpenID Connect Discovery 1.0, Section 3.
   *
   * @param supported whether the {@code request_uri} parameter is supported
   * @return this builder
   */
  public @NonNull B requestUriParameterSupported(final @Nullable Boolean supported) {
    return this.parameter("request_uri_parameter_supported", supported);
  }

  /**
   * Sets {@code require_request_uri_registration}, defined by OpenID Connect Discovery 1.0, Section 3.
   *
   * @param required whether request URIs must be registered
   * @return this builder
   */
  public @NonNull B requireRequestUriRegistration(final @Nullable Boolean required) {
    return this.parameter("require_request_uri_registration", required);
  }

  /**
   * Sets {@code ui_locales_supported}, defined by OpenID Connect Discovery 1.0, Section 3.
   *
   * @param languageTags the supported language tags
   * @return this builder
   */
  public @NonNull B uiLocalesSupported(final @Nullable List<LangTag> languageTags) {
    return this.parameter("ui_locales_supported", toList(languageTags, LangTag::toString));
  }

  /**
   * Sets {@code ui_locales_supported}, defined by OpenID Connect Discovery 1.0, Section 3.
   *
   * @param languageTags the supported language tags, for example, {@code sv} and {@code en}
   * @return this builder
   * @throws IllegalArgumentException if a language tag is invalid
   */
  public @NonNull B uiLocalesSupported(final @NonNull String @NonNull ... languageTags)
      throws IllegalArgumentException {
    Objects.requireNonNull(languageTags, "languageTags must not be null");
    return this.uiLocalesSupported(Arrays.stream(languageTags).map(AbstractMetadataBuilder::toLangTag).toList());
  }

  /**
   * Sets {@code claims_locales_supported}, defined by OpenID Connect Discovery 1.0, Section 3.
   *
   * @param languageTags the supported language tags
   * @return this builder
   */
  public @NonNull B claimsLocalesSupported(final @Nullable List<LangTag> languageTags) {
    return this.parameter("claims_locales_supported", toList(languageTags, LangTag::toString));
  }

  /**
   * Sets {@code claims_locales_supported}, defined by OpenID Connect Discovery 1.0, Section 3.
   *
   * @param languageTags the supported language tags
   * @return this builder
   * @throws IllegalArgumentException if a language tag is invalid
   */
  public @NonNull B claimsLocalesSupported(final @NonNull String @NonNull ... languageTags)
      throws IllegalArgumentException {
    Objects.requireNonNull(languageTags, "languageTags must not be null");
    return this.claimsLocalesSupported(Arrays.stream(languageTags).map(AbstractMetadataBuilder::toLangTag).toList());
  }

  /**
   * Sets {@code service_documentation}, defined by OpenID Connect Discovery 1.0, Section 3.
   *
   * @param uri the URI of the service documentation
   * @return this builder
   */
  public @NonNull B serviceDocumentation(final @Nullable URI uri) {
    return this.parameter("service_documentation", toString(uri));
  }

  /**
   * Sets {@code op_policy_uri}, defined by OpenID Connect Discovery 1.0, Section 3.
   *
   * @param uri the policy URI
   * @return this builder
   */
  public @NonNull B opPolicyUri(final @Nullable URI uri) {
    return this.parameter("op_policy_uri", toString(uri));
  }

  /**
   * Sets {@code op_tos_uri}, defined by OpenID Connect Discovery 1.0, Section 3.
   *
   * @param uri the terms of service URI
   * @return this builder
   */
  public @NonNull B opTosUri(final @Nullable URI uri) {
    return this.parameter("op_tos_uri", toString(uri));
  }

  /**
   * Sets {@code https://id.oidc.se/disco/userMessageSupported}, defined by Authentication Request Parameter Extensions
   * for the Swedish OpenID Connect Profile, Section 3.1.1.
   *
   * @param supported whether the user message request parameter is supported
   * @return this builder
   */
  public @NonNull B userMessageSupported(final @Nullable Boolean supported) {
    return this.parameter(ParameterConstants.USER_MESSAGE_SUPPORTED_PARAM_NAME, supported);
  }

  /**
   * Sets {@code https://id.oidc.se/disco/userMessageSupportedMimeTypes}, defined by Authentication Request Parameter
   * Extensions for the Swedish OpenID Connect Profile, Section 3.1.2.
   *
   * @param mimeTypes the supported MIME types of user messages
   * @return this builder
   */
  public @NonNull B userMessageSupportedMimeTypes(final @Nullable List<String> mimeTypes) {
    return this.parameter(ParameterConstants.USER_MESSAGE_SUPPORTED_MIMETYPES_PARAM_NAME, toList(mimeTypes, m -> m));
  }

  /**
   * Sets {@code https://id.oidc.se/disco/authnProviderSupported}, defined by Authentication Request Parameter
   * Extensions for the Swedish OpenID Connect Profile, Section 3.2.
   *
   * @param supported whether the requested authentication provider parameter is supported
   * @return this builder
   */
  public @NonNull B authnProviderSupported(final @Nullable Boolean supported) {
    return this.parameter(ParameterConstants.REQUESTED_PROVIDER_SUPPORTED_PARAM_NAME, supported);
  }

}
