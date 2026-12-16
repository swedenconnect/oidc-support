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
import com.nimbusds.oauth2.sdk.ResponseType;
import com.nimbusds.oauth2.sdk.Scope;
import com.nimbusds.oauth2.sdk.auth.ClientAuthenticationMethod;
import com.nimbusds.openid.connect.sdk.SubjectType;
import com.nimbusds.openid.connect.sdk.claims.ACR;
import com.nimbusds.openid.connect.sdk.federation.registration.ClientRegistrationType;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Base class for builders of OpenID Connect Relying Party metadata.
 * <p>
 * The builder has methods for the parameters of OpenID Connect Dynamic Client Registration 1.0, Section 2, for {@code
 * scope}, defined by RFC 7591, Section 2, for {@code post_logout_redirect_uris}, defined by OpenID Connect RP-Initiated
 * Logout 1.0, Section 3.1, for {@code client_registration_types}, defined by OpenID Federation 1.0, Section 5.1.2, and
 * for the parameters of OpenID Connect Relying Party Metadata Choices 1.0, Section 2, whose single-valued parameter the
 * builder also has a method for. Other parameters are set with {@link #parameter(String, Object)}.
 * </p>
 *
 * @param <B> the type of the builder
 * @param <T> the type of the built metadata object
 * @author Martin Lindström
 */
public abstract class AbstractRelyingPartyMetadataBuilder<B extends AbstractRelyingPartyMetadataBuilder<B, T>, T>
    extends AbstractMetadataBuilder<B, T> {

  /**
   * Default constructor.
   */
  protected AbstractRelyingPartyMetadataBuilder() {
  }

  /**
   * Constructor setting the parameters of the given metadata. The values are copied, and a {@code null} value is
   * ignored.
   *
   * @param metadata the metadata, with parameter names as keys and JSON values (string, number, boolean, list, or
   *     map) as values
   */
  protected AbstractRelyingPartyMetadataBuilder(final @NonNull Map<String, ?> metadata) {
    super(metadata);
  }

  /**
   * Copy constructor. The new builder gets a copy of the parameters of the given builder.
   *
   * @param builder the Relying Party metadata builder to copy
   */
  protected AbstractRelyingPartyMetadataBuilder(final @NonNull AbstractRelyingPartyMetadataBuilder<?, ?> builder) {
    super(builder);
  }

  /**
   * Sets {@code redirect_uris}, defined by OpenID Connect Dynamic Client Registration 1.0, Section 2.
   *
   * @param redirectUris the redirection URIs
   * @return this builder
   */
  public @NonNull B redirectUris(final @Nullable List<URI> redirectUris) {
    return this.parameter("redirect_uris", toList(redirectUris, URI::toString));
  }

  /**
   * Sets {@code response_types}, defined by OpenID Connect Dynamic Client Registration 1.0, Section 2.
   *
   * @param responseTypes the response types
   * @return this builder
   */
  public @NonNull B responseTypes(final @Nullable List<ResponseType> responseTypes) {
    return this.parameter("response_types", toList(responseTypes, ResponseType::toString));
  }

  /**
   * Sets {@code grant_types}, defined by OpenID Connect Dynamic Client Registration 1.0, Section 2.
   *
   * @param grantTypes the grant types
   * @return this builder
   */
  public @NonNull B grantTypes(final @Nullable List<GrantType> grantTypes) {
    return this.parameter("grant_types", toList(grantTypes, GrantType::getValue));
  }

  /**
   * Sets {@code client_registration_types}, defined by OpenID Federation 1.0, Section 5.1.2.
   *
   * @param clientRegistrationTypes the client registration types
   * @return this builder
   */
  public @NonNull B clientRegistrationTypes(final @Nullable List<ClientRegistrationType> clientRegistrationTypes) {
    return this.parameter("client_registration_types",
        toList(clientRegistrationTypes, ClientRegistrationType::getValue));
  }

  /**
   * Sets {@code client_name}, defined by OpenID Connect Dynamic Client Registration 1.0, Section 2.
   *
   * @param clientName the client name
   * @return this builder
   */
  public @NonNull B clientName(final @Nullable String clientName) {
    return this.parameter("client_name", clientName);
  }

  /**
   * Sets {@code client_name} for a language. The parameter is defined by OpenID Connect Dynamic Client Registration
   * 1.0, Section 2.
   *
   * @param clientName the client name
   * @param languageTag the language tag
   * @return this builder
   */
  public @NonNull B clientName(final @Nullable String clientName, final @NonNull LangTag languageTag) {
    return this.parameter(
        "client_name", Objects.requireNonNull(languageTag, "languageTag must not be null"), clientName);
  }

  /**
   * Sets {@code client_name} for a language. The parameter is defined by OpenID Connect Dynamic Client Registration
   * 1.0, Section 2.
   *
   * @param clientName the client name
   * @param languageTag the language tag, for example, {@code sv}
   * @return this builder
   * @throws IllegalArgumentException if the language tag is invalid
   */
  public @NonNull B clientName(final @Nullable String clientName, final @NonNull String languageTag)
      throws IllegalArgumentException {
    return this.clientName(clientName, toLangTag(languageTag));
  }

  /**
   * Sets {@code client_uri}, defined by OpenID Connect Dynamic Client Registration 1.0, Section 2.
   *
   * @param clientUri the client URI
   * @return this builder
   */
  public @NonNull B clientUri(final @Nullable URI clientUri) {
    return this.parameter("client_uri", toString(clientUri));
  }

  /**
   * Sets {@code client_uri} for a language. The parameter is defined by OpenID Connect Dynamic Client Registration 1.0,
   * Section 2.
   *
   * @param clientUri the client URI
   * @param languageTag the language tag
   * @return this builder
   */
  public @NonNull B clientUri(final @Nullable URI clientUri, final @NonNull LangTag languageTag) {
    return this.parameter(
        "client_uri", Objects.requireNonNull(languageTag, "languageTag must not be null"), toString(clientUri));
  }

  /**
   * Sets {@code client_uri} for a language. The parameter is defined by OpenID Connect Dynamic Client Registration 1.0,
   * Section 2.
   *
   * @param clientUri the client URI
   * @param languageTag the language tag, for example, {@code sv}
   * @return this builder
   * @throws IllegalArgumentException if the language tag is invalid
   */
  public @NonNull B clientUri(final @Nullable URI clientUri, final @NonNull String languageTag)
      throws IllegalArgumentException {
    return this.clientUri(clientUri, toLangTag(languageTag));
  }

  /**
   * Sets {@code tos_uri}, defined by OpenID Connect Dynamic Client Registration 1.0, Section 2.
   *
   * @param tosUri the terms of service URI
   * @return this builder
   */
  public @NonNull B tosUri(final @Nullable URI tosUri) {
    return this.parameter("tos_uri", toString(tosUri));
  }

  /**
   * Sets {@code subject_type}, defined by OpenID Connect Dynamic Client Registration 1.0, Section 2.
   *
   * @param subjectType the subject type
   * @return this builder
   */
  public @NonNull B subjectType(final @Nullable SubjectType subjectType) {
    return this.parameter("subject_type", subjectType == null ? null : subjectType.toString());
  }

  /**
   * Sets {@code sector_identifier_uri}, defined by OpenID Connect Dynamic Client Registration 1.0, Section 2.
   *
   * @param sectorIdentifierUri the sector identifier URI
   * @return this builder
   */
  public @NonNull B sectorIdentifierUri(final @Nullable URI sectorIdentifierUri) {
    return this.parameter("sector_identifier_uri", toString(sectorIdentifierUri));
  }

  /**
   * Sets {@code token_endpoint_auth_method}, defined by OpenID Connect Dynamic Client Registration 1.0, Section 2.
   *
   * @param method the client authentication method
   * @return this builder
   */
  public @NonNull B tokenEndpointAuthMethod(final @Nullable ClientAuthenticationMethod method) {
    return this.parameter("token_endpoint_auth_method", toString(method));
  }

  /**
   * Sets {@code token_endpoint_auth_signing_alg}, defined by OpenID Connect Dynamic Client Registration 1.0, Section 2.
   *
   * @param algorithm the algorithm
   * @return this builder
   */
  public @NonNull B tokenEndpointAuthSigningAlg(final @Nullable JWSAlgorithm algorithm) {
    return this.parameter("token_endpoint_auth_signing_alg", toString(algorithm));
  }

  /**
   * Sets {@code scope}, defined by RFC 7591, Section 2.
   *
   * @param scope the scope values
   * @return this builder
   */
  public @NonNull B scope(final @Nullable Scope scope) {
    return this.parameter("scope", scope == null ? null : scope.toString());
  }

  /**
   * Sets {@code default_acr_values}, defined by OpenID Connect Dynamic Client Registration 1.0, Section 2.
   *
   * @param acrs the default ACR values
   * @return this builder
   */
  public @NonNull B defaultAcrValues(final @Nullable List<ACR> acrs) {
    return this.parameter("default_acr_values", toList(acrs, ACR::getValue));
  }

  /**
   * Sets {@code default_max_age}, defined by OpenID Connect Dynamic Client Registration 1.0, Section 2.
   *
   * @param defaultMaxAge the default maximum authentication age, in seconds
   * @return this builder
   */
  public @NonNull B defaultMaxAge(final @Nullable Integer defaultMaxAge) {
    return this.parameter("default_max_age", defaultMaxAge);
  }

  /**
   * Sets {@code require_auth_time}, defined by OpenID Connect Dynamic Client Registration 1.0, Section 2.
   *
   * @param requireAuthTime whether the {@code auth_time} claim is required
   * @return this builder
   */
  public @NonNull B requireAuthTime(final @Nullable Boolean requireAuthTime) {
    return this.parameter("require_auth_time", requireAuthTime);
  }

  /**
   * Sets {@code request_uris}, defined by OpenID Connect Dynamic Client Registration 1.0, Section 2.
   *
   * @param requestUris the request URIs
   * @return this builder
   */
  public @NonNull B requestUris(final @Nullable List<URI> requestUris) {
    return this.parameter("request_uris", toList(requestUris, URI::toString));
  }

  /**
   * Sets {@code initiate_login_uri}, defined by OpenID Connect Dynamic Client Registration 1.0, Section 2.
   *
   * @param initiateLoginUri the URI that a third party can use to initiate a login
   * @return this builder
   */
  public @NonNull B initiateLoginUri(final @Nullable URI initiateLoginUri) {
    return this.parameter("initiate_login_uri", toString(initiateLoginUri));
  }

  /**
   * Sets {@code post_logout_redirect_uris}, defined by OpenID Connect RP-Initiated Logout 1.0, Section 3.1.
   *
   * @param uris the post logout redirection URIs
   * @return this builder
   */
  public @NonNull B postLogoutRedirectUris(final @Nullable List<URI> uris) {
    return this.parameter("post_logout_redirect_uris", toList(uris, URI::toString));
  }

  /**
   * Sets {@code id_token_signed_response_alg}, defined by OpenID Connect Dynamic Client Registration 1.0, Section 2.
   *
   * @param algorithm the algorithm
   * @return this builder
   */
  public @NonNull B idTokenSignedResponseAlg(final @Nullable JWSAlgorithm algorithm) {
    return this.parameter("id_token_signed_response_alg", toString(algorithm));
  }

  /**
   * Sets {@code id_token_encrypted_response_alg}, defined by OpenID Connect Dynamic Client Registration 1.0, Section 2.
   *
   * @param algorithm the algorithm
   * @return this builder
   */
  public @NonNull B idTokenEncryptedResponseAlg(final @Nullable JWEAlgorithm algorithm) {
    return this.parameter("id_token_encrypted_response_alg", toString(algorithm));
  }

  /**
   * Sets {@code id_token_encrypted_response_enc}, defined by OpenID Connect Dynamic Client Registration 1.0, Section 2.
   *
   * @param method the encryption method
   * @return this builder
   */
  public @NonNull B idTokenEncryptedResponseEnc(final @Nullable EncryptionMethod method) {
    return this.parameter("id_token_encrypted_response_enc", toString(method));
  }

  /**
   * Sets {@code userinfo_signed_response_alg}, defined by OpenID Connect Dynamic Client Registration 1.0, Section 2.
   *
   * @param algorithm the algorithm
   * @return this builder
   */
  public @NonNull B userinfoSignedResponseAlg(final @Nullable JWSAlgorithm algorithm) {
    return this.parameter("userinfo_signed_response_alg", toString(algorithm));
  }

  /**
   * Sets {@code userinfo_encrypted_response_alg}, defined by OpenID Connect Dynamic Client Registration 1.0, Section 2.
   *
   * @param algorithm the algorithm
   * @return this builder
   */
  public @NonNull B userinfoEncryptedResponseAlg(final @Nullable JWEAlgorithm algorithm) {
    return this.parameter("userinfo_encrypted_response_alg", toString(algorithm));
  }

  /**
   * Sets {@code userinfo_encrypted_response_enc}, defined by OpenID Connect Dynamic Client Registration 1.0, Section 2.
   *
   * @param method the encryption method
   * @return this builder
   */
  public @NonNull B userinfoEncryptedResponseEnc(final @Nullable EncryptionMethod method) {
    return this.parameter("userinfo_encrypted_response_enc", toString(method));
  }

  /**
   * Sets {@code request_object_signing_alg}, defined by OpenID Connect Dynamic Client Registration 1.0, Section 2.
   *
   * @param algorithm the algorithm
   * @return this builder
   */
  public @NonNull B requestObjectSigningAlg(final @Nullable JWSAlgorithm algorithm) {
    return this.parameter("request_object_signing_alg", toString(algorithm));
  }

  /**
   * Sets {@code request_object_encryption_alg}, defined by OpenID Connect Dynamic Client Registration 1.0, Section 2.
   *
   * @param algorithm the algorithm
   * @return this builder
   */
  public @NonNull B requestObjectEncryptionAlg(final @Nullable JWEAlgorithm algorithm) {
    return this.parameter("request_object_encryption_alg", toString(algorithm));
  }

  /**
   * Sets {@code request_object_encryption_enc}, defined by OpenID Connect Dynamic Client Registration 1.0, Section 2.
   *
   * @param method the encryption method
   * @return this builder
   */
  public @NonNull B requestObjectEncryptionEnc(final @Nullable EncryptionMethod method) {
    return this.parameter("request_object_encryption_enc", toString(method));
  }

  /**
   * Sets {@code subject_types_supported}, defined by OpenID Connect Relying Party Metadata Choices 1.0, Section 2.
   *
   * @param subjectTypes the subject types
   * @return this builder
   */
  public @NonNull B subjectTypesSupported(final @Nullable List<SubjectType> subjectTypes) {
    return this.parameter("subject_types_supported", toList(subjectTypes, SubjectType::toString));
  }

  /**
   * Sets {@code id_token_signing_alg_values_supported}, defined by OpenID Connect Relying Party Metadata Choices 1.0,
   * Section 2.
   *
   * @param algorithms the algorithms
   * @return this builder
   */
  public @NonNull B idTokenSigningAlgValuesSupported(final @Nullable List<JWSAlgorithm> algorithms) {
    return this.parameter("id_token_signing_alg_values_supported", toList(algorithms, JWSAlgorithm::getName));
  }

  /**
   * Sets {@code id_token_encryption_alg_values_supported}, defined by OpenID Connect Relying Party Metadata Choices
   * 1.0, Section 2.
   *
   * @param algorithms the algorithms
   * @return this builder
   */
  public @NonNull B idTokenEncryptionAlgValuesSupported(final @Nullable List<JWEAlgorithm> algorithms) {
    return this.parameter("id_token_encryption_alg_values_supported", toList(algorithms, JWEAlgorithm::getName));
  }

  /**
   * Sets {@code id_token_encryption_enc_values_supported}, defined by OpenID Connect Relying Party Metadata Choices
   * 1.0, Section 2.
   *
   * @param methods the encryption methods
   * @return this builder
   */
  public @NonNull B idTokenEncryptionEncValuesSupported(final @Nullable List<EncryptionMethod> methods) {
    return this.parameter("id_token_encryption_enc_values_supported", toList(methods, EncryptionMethod::getName));
  }

  /**
   * Sets {@code userinfo_signing_alg_values_supported}, defined by OpenID Connect Relying Party Metadata Choices 1.0,
   * Section 2.
   *
   * @param algorithms the algorithms
   * @return this builder
   */
  public @NonNull B userinfoSigningAlgValuesSupported(final @Nullable List<JWSAlgorithm> algorithms) {
    return this.parameter("userinfo_signing_alg_values_supported", toList(algorithms, JWSAlgorithm::getName));
  }

  /**
   * Sets {@code userinfo_encryption_alg_values_supported}, defined by OpenID Connect Relying Party Metadata Choices
   * 1.0, Section 2.
   *
   * @param algorithms the algorithms
   * @return this builder
   */
  public @NonNull B userinfoEncryptionAlgValuesSupported(final @Nullable List<JWEAlgorithm> algorithms) {
    return this.parameter("userinfo_encryption_alg_values_supported", toList(algorithms, JWEAlgorithm::getName));
  }

  /**
   * Sets {@code userinfo_encryption_enc_values_supported}, defined by OpenID Connect Relying Party Metadata Choices
   * 1.0, Section 2.
   *
   * @param methods the encryption methods
   * @return this builder
   */
  public @NonNull B userinfoEncryptionEncValuesSupported(final @Nullable List<EncryptionMethod> methods) {
    return this.parameter("userinfo_encryption_enc_values_supported", toList(methods, EncryptionMethod::getName));
  }

  /**
   * Sets {@code request_object_signing_alg_values_supported}, defined by OpenID Connect Relying Party Metadata Choices
   * 1.0, Section 2.
   *
   * @param algorithms the algorithms
   * @return this builder
   */
  public @NonNull B requestObjectSigningAlgValuesSupported(final @Nullable List<JWSAlgorithm> algorithms) {
    return this.parameter("request_object_signing_alg_values_supported", toList(algorithms, JWSAlgorithm::getName));
  }

  /**
   * Sets {@code request_object_encryption_alg_values_supported}, defined by OpenID Connect Relying Party Metadata
   * Choices 1.0, Section 2.
   *
   * @param algorithms the algorithms
   * @return this builder
   */
  public @NonNull B requestObjectEncryptionAlgValuesSupported(final @Nullable List<JWEAlgorithm> algorithms) {
    return this.parameter("request_object_encryption_alg_values_supported", toList(algorithms, JWEAlgorithm::getName));
  }

  /**
   * Sets {@code request_object_encryption_enc_values_supported}, defined by OpenID Connect Relying Party Metadata
   * Choices 1.0, Section 2.
   *
   * @param methods the encryption methods
   * @return this builder
   */
  public @NonNull B requestObjectEncryptionEncValuesSupported(final @Nullable List<EncryptionMethod> methods) {
    return this.parameter("request_object_encryption_enc_values_supported", toList(methods, EncryptionMethod::getName));
  }

  /**
   * Sets {@code token_endpoint_auth_methods_supported}, defined by OpenID Connect Relying Party Metadata Choices 1.0,
   * Section 2.
   *
   * @param methods the client authentication methods
   * @return this builder
   */
  public @NonNull B tokenEndpointAuthMethodsSupported(final @Nullable List<ClientAuthenticationMethod> methods) {
    return this.parameter("token_endpoint_auth_methods_supported",
        toList(methods, ClientAuthenticationMethod::getValue));
  }

  /**
   * Sets {@code token_endpoint_auth_signing_alg_values_supported}, defined by OpenID Connect Relying Party Metadata
   * Choices 1.0, Section 2.
   *
   * @param algorithms the algorithms
   * @return this builder
   */
  public @NonNull B tokenEndpointAuthSigningAlgValuesSupported(final @Nullable List<JWSAlgorithm> algorithms) {
    return this.parameter("token_endpoint_auth_signing_alg_values_supported",
        toList(algorithms, JWSAlgorithm::getName));
  }

}
