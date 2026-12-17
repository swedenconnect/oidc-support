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

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.langtag.LangTag;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.connect.sdk.SubjectType;
import com.nimbusds.openid.connect.sdk.federation.registration.ClientRegistrationType;
import net.minidev.json.JSONObject;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import se.oidc.nimbus.claims.ParameterConstants;

import java.net.URI;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.BiConsumer;
import java.util.function.Predicate;

/**
 * Extension of Nimbus' implementation of OpenID Provider metadata,
 * {@link com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata}.
 * <p>
 * The default value for a parameter that is not set should be determined by the consumer of the metadata, but the
 * Nimbus class assigns some defaults itself. Its {@code toJSONObject()} writes{@code request_uri_parameter_supported}
 * as {@code true} when it was never set. It also leaves out boolean parameters that are {@code false}, since it keeps
 * them as primitive fields and cannot tell a value that was set from a default. This class keeps track of which of
 * these parameters were set, through a setter or in the parsed JSON, and {@link #toJSONObject()} writes only those.
 * The Nimbus class also leaves out {@code federation_registration_endpoint} unless
 * {@code client_registration_types_supported} contains {@code explicit}. This class writes it whenever it is set.
 * </p>
 * <p>
 * The class also has getters and setters for the parameters of OpenID Federation 1.0, Section 5.2.2, that the Nimbus
 * class lacks, for {@code organization_identifier}, and for the discovery parameters of the Swedish OpenID Connect
 * profile. A value for a language is held under the parameter name followed by {@code #} and the language tag, for
 * example, {@code display_name#sv}. Note that {@link #getPolicyURI()} and {@link #setPolicyURI(URI)} handle
 * {@code policy_uri} of OpenID Federation 1.0, and not {@code op_policy_uri} as in the Nimbus class. Use
 * {@link #getOpPolicyURI()} and {@link #setOpPolicyURI(URI)} for {@code op_policy_uri}.
 * </p>
 * <p>
 * The handling of the defaults is to be removed when the Nimbus SDK handles them.
 * </p>
 *
 * @author Martin Lindström
 */
public class OIDCProviderMetadata extends com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata {

  /** The name of the federation registration endpoint parameter. */
  private static final String FEDERATION_REGISTRATION_ENDPOINT = "federation_registration_endpoint";

  // Names of parameters held as custom parameters
  private static final String POLICY_URI = "policy_uri";
  private static final String ORGANIZATION_NAME = "organization_name";
  private static final String ORGANIZATION_IDENTIFIER = "organization_identifier";
  private static final String ORGANIZATION_URI = "organization_uri";
  private static final String DISPLAY_NAME = "display_name";
  private static final String DESCRIPTION = "description";
  private static final String KEYWORDS = "keywords";
  private static final String CONTACTS = "contacts";
  private static final String LOGO_URI = "logo_uri";
  private static final String INFORMATION_URI = "information_uri";

  /** The boolean parameters, with how each is read and set. */
  private static final Map<String, BooleanParameter> BOOLEAN_PARAMETERS = booleanParameters();

  /** The names of the parameters that {@link #parse(JSONObject)} copies from the parsed Nimbus object. */
  static final Set<String> COPIED_PARAMETER_NAMES = Set.of(
      "acr_values_supported", "attachments_supported", "authorization_details_types_supported",
      "authorization_encryption_alg_values_supported", "authorization_encryption_enc_values_supported",
      "authorization_endpoint", "authorization_response_iss_parameter_supported",
      "authorization_signing_alg_values_supported", "backchannel_authentication_endpoint",
      "backchannel_authentication_request_signing_alg_values_supported", "backchannel_logout_session_supported",
      "backchannel_logout_supported", "backchannel_token_delivery_modes_supported",
      "backchannel_user_code_parameter_supported", "check_session_iframe", "claim_types_supported",
      "claims_in_verified_claims_supported", "claims_locales_supported", "claims_parameter_supported",
      "claims_supported", "client_registration_types_supported", "code_challenge_methods_supported",
      "device_authorization_endpoint", "digest_algorithms_supported", "display_values_supported",
      "documents_methods_supported", "documents_supported", "documents_validation_methods_supported",
      "documents_verification_methods_supported", "dpop_signing_alg_values_supported", "electronic_records_supported",
      "end_session_endpoint", "evidence_supported", "federation_registration_endpoint",
      "frontchannel_logout_session_supported", "frontchannel_logout_supported", "grant_types_supported",
      "id_documents_supported", "id_documents_verification_methods_supported",
      "id_token_encryption_alg_values_supported", "id_token_encryption_enc_values_supported",
      "id_token_signing_alg_values_supported", "incremental_authz_types_supported", "introspection_endpoint",
      "introspection_endpoint_auth_methods_supported", "introspection_endpoint_auth_signing_alg_values_supported",
      "issuer", "jwks", "jwks_uri", "mtls_endpoint_aliases", "native_sso_supported", "op_policy_uri", "op_tos_uri",
      "organization_name", "prompt_values_supported", "pushed_authorization_request_endpoint",
      "registration_endpoint", "request_authentication_methods_supported",
      "request_authentication_signing_alg_values_supported", "request_object_encryption_alg_values_supported",
      "request_object_encryption_enc_values_supported", "request_object_endpoint",
      "request_object_signing_alg_values_supported", "request_parameter_supported",
      "request_uri_parameter_supported", "require_pushed_authorization_requests",
      "require_request_uri_registration", "require_signed_request_object", "response_modes_supported",
      "response_types_supported", "revocation_endpoint", "revocation_endpoint_auth_methods_supported",
      "revocation_endpoint_auth_signing_alg_values_supported", "scopes_supported", "service_documentation",
      "signed_jwks_uri", "subject_types_supported", "tls_client_certificate_bound_access_tokens", "token_endpoint",
      "token_endpoint_auth_methods_supported", "token_endpoint_auth_signing_alg_values_supported",
      "trust_frameworks_supported", "ui_locales_supported", "userinfo_encryption_alg_values_supported",
      "userinfo_encryption_enc_values_supported", "userinfo_endpoint", "userinfo_signing_alg_values_supported",
      "verified_claims_supported");

  /**
   * The names of the boolean parameters that were assigned. Not initialized in its declaration, since the constructor
   * of the Nimbus class calls setters that are overridden here.
   */
  private Set<String> assigned;

  /**
   * Constructor.
   *
   * @param issuer the issuer identifier
   * @param subjectTypes the supported subject types
   * @param jwkSetURI the JWK set URI
   */
  public OIDCProviderMetadata(
      final @NonNull Issuer issuer, final @NonNull List<SubjectType> subjectTypes, final @NonNull URI jwkSetURI) {
    super(issuer, subjectTypes, jwkSetURI);
    this.assigned = new HashSet<>();
  }

  /**
   * Constructor for an OpenID Provider in an OpenID Federation. One of {@code jwkSetURI}, {@code signedJWKSetURI}, and
   * {@code jwkSet} must be given.
   *
   * @param issuer the issuer identifier
   * @param subjectTypes the supported subject types
   * @param clientRegistrationTypes the supported client registration types
   * @param jwkSetURI the JWK set URI
   * @param signedJWKSetURI the signed JWK set URI
   * @param jwkSet the JWK set
   */
  public OIDCProviderMetadata(final @NonNull Issuer issuer, final @NonNull List<SubjectType> subjectTypes,
      final @Nullable List<ClientRegistrationType> clientRegistrationTypes, final @Nullable URI jwkSetURI,
      final @Nullable URI signedJWKSetURI, final @Nullable JWKSet jwkSet) {
    super(issuer, subjectTypes, clientRegistrationTypes, jwkSetURI, signedJWKSetURI, jwkSet);
    this.assigned = new HashSet<>();
  }

  /**
   * Creates an object with all parameters of the given Nimbus metadata. No boolean parameter is recorded as assigned.
   *
   * @param metadata the Nimbus metadata
   */
  @SuppressWarnings("deprecation") // documents_supported and id_documents_supported are still registered by Nimbus
  private OIDCProviderMetadata(final com.nimbusds.openid.connect.sdk.op.@NonNull OIDCProviderMetadata metadata) {
    super(metadata.getIssuer(), metadata.getSubjectTypes(), metadata.getClientRegistrationTypes(),
        metadata.getJWKSetURI(), metadata.getSignedJWKSetURI(), metadata.getJWKSet());

    // Endpoints
    this.setAuthorizationEndpointURI(metadata.getAuthorizationEndpointURI());
    this.setTokenEndpointURI(metadata.getTokenEndpointURI());
    this.setRegistrationEndpointURI(metadata.getRegistrationEndpointURI());
    this.setIntrospectionEndpointURI(metadata.getIntrospectionEndpointURI());
    this.setRevocationEndpointURI(metadata.getRevocationEndpointURI());
    this.setRequestObjectEndpoint(metadata.getRequestObjectEndpoint());
    this.setPushedAuthorizationRequestEndpointURI(metadata.getPushedAuthorizationRequestEndpointURI());
    this.setDeviceAuthorizationEndpointURI(metadata.getDeviceAuthorizationEndpointURI());
    this.setBackChannelAuthenticationEndpointURI(metadata.getBackChannelAuthenticationEndpointURI());
    this.setFederationRegistrationEndpointURI(metadata.getFederationRegistrationEndpointURI());
    this.setUserInfoEndpointURI(metadata.getUserInfoEndpointURI());
    this.setCheckSessionIframeURI(metadata.getCheckSessionIframeURI());
    this.setEndSessionEndpointURI(metadata.getEndSessionEndpointURI());
    this.setMtlsEndpointAliases(metadata.getMtlsEndpointAliases());

    // OAuth 2.0 Authorization Server parameters
    this.setScopes(metadata.getScopes());
    this.setResponseTypes(metadata.getResponseTypes());
    this.setResponseModes(metadata.getResponseModes());
    this.setGrantTypes(metadata.getGrantTypes());
    this.setCodeChallengeMethods(metadata.getCodeChallengeMethods());
    this.setTokenEndpointAuthMethods(metadata.getTokenEndpointAuthMethods());
    this.setTokenEndpointJWSAlgs(metadata.getTokenEndpointJWSAlgs());
    this.setIntrospectionEndpointAuthMethods(metadata.getIntrospectionEndpointAuthMethods());
    this.setIntrospectionEndpointJWSAlgs(metadata.getIntrospectionEndpointJWSAlgs());
    this.setRevocationEndpointAuthMethods(metadata.getRevocationEndpointAuthMethods());
    this.setRevocationEndpointJWSAlgs(metadata.getRevocationEndpointJWSAlgs());
    this.setRequestObjectJWSAlgs(metadata.getRequestObjectJWSAlgs());
    this.setRequestObjectJWEAlgs(metadata.getRequestObjectJWEAlgs());
    this.setRequestObjectJWEEncs(metadata.getRequestObjectJWEEncs());
    this.setUILocales(metadata.getUILocales());
    this.setServiceDocsURI(metadata.getServiceDocsURI());
    this.setOpPolicyURI(metadata.getPolicyURI());
    this.setTermsOfServiceURI(metadata.getTermsOfServiceURI());
    this.setDPoPJWSAlgs(metadata.getDPoPJWSAlgs());
    this.setAuthorizationJWSAlgs(metadata.getAuthorizationJWSAlgs());
    this.setAuthorizationJWEAlgs(metadata.getAuthorizationJWEAlgs());
    this.setAuthorizationJWEEncs(metadata.getAuthorizationJWEEncs());
    this.setAuthorizationDetailsTypes(metadata.getAuthorizationDetailsTypes());
    this.setIncrementalAuthorizationTypes(metadata.getIncrementalAuthorizationTypes());
    this.setBackChannelTokenDeliveryModes(metadata.getBackChannelTokenDeliveryModes());
    this.setBackChannelAuthenticationRequestJWSAlgs(metadata.getBackChannelAuthenticationRequestJWSAlgs());
    this.setPromptTypes(metadata.getPromptTypes());
    this.setOrganizationName(metadata.getOrganizationName());
    this.setClientRegistrationAuthnMethods(metadata.getClientRegistrationAuthnMethods());
    this.setClientRegistrationAuthnJWSAlgs(metadata.getClientRegistrationAuthnJWSAlgs());

    // OpenID Provider parameters
    this.setACRs(metadata.getACRs());
    this.setIDTokenJWSAlgs(metadata.getIDTokenJWSAlgs());
    this.setIDTokenJWEAlgs(metadata.getIDTokenJWEAlgs());
    this.setIDTokenJWEEncs(metadata.getIDTokenJWEEncs());
    this.setUserInfoJWSAlgs(metadata.getUserInfoJWSAlgs());
    this.setUserInfoJWEAlgs(metadata.getUserInfoJWEAlgs());
    this.setUserInfoJWEEncs(metadata.getUserInfoJWEEncs());
    this.setDisplays(metadata.getDisplays());
    this.setClaimTypes(metadata.getClaimTypes());
    this.setClaims(metadata.getClaims());
    this.setClaimLocales(metadata.getClaimsLocales());
    this.setIdentityTrustFrameworks(metadata.getIdentityTrustFrameworks());
    this.setIdentityEvidenceTypes(metadata.getIdentityEvidenceTypes());
    this.setDocumentTypes(metadata.getDocumentTypes());
    this.setIdentityDocumentTypes(metadata.getIdentityDocumentTypes());
    this.setDocumentMethods(metadata.getDocumentMethods());
    this.setDocumentValidationMethods(metadata.getDocumentValidationMethods());
    this.setDocumentVerificationMethods(metadata.getDocumentVerificationMethods());
    this.setElectronicRecordTypes(metadata.getElectronicRecordTypes());
    this.setIdentityVerificationMethods(metadata.getIdentityVerificationMethods());
    this.setVerifiedClaims(metadata.getVerifiedClaims());
    this.setAttachmentTypes(metadata.getAttachmentTypes());
    this.setAttachmentDigestAlgs(metadata.getAttachmentDigestAlgs());

    metadata.getCustomParameters().forEach(this::setCustomParameter);

    // The boolean parameters keep their defaults here. parse() sets those that are present in the JSON.
    this.assigned = new HashSet<>();
  }

  /**
   * Parses OpenID Provider metadata. The boolean parameters that are present in the JSON are recorded as assigned.
   *
   * @param jsonObject the JSON object to parse
   * @return the metadata
   * @throws ParseException if the JSON object could not be parsed to OpenID Provider metadata
   */
  public static @NonNull OIDCProviderMetadata parse(final @NonNull JSONObject jsonObject) throws ParseException {
    final OIDCProviderMetadata metadata =
        new OIDCProviderMetadata(com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata.parse(jsonObject));
    checkCustomParameters(metadata.getCustomParameters());
    for (final Map.Entry<String, BooleanParameter> entry : BOOLEAN_PARAMETERS.entrySet()) {
      if (jsonObject.get(entry.getKey()) != null) {
        entry.getValue().setter().accept(metadata, JSONObjectUtils.getBoolean(jsonObject, entry.getKey()));
      }
    }
    // Nimbus drops the endpoint when client_registration_types_supported is missing
    metadata.setFederationRegistrationEndpointURI(
        JSONObjectUtils.getURI(jsonObject, FEDERATION_REGISTRATION_ENDPOINT, null));
    return metadata;
  }

  /**
   * Parses OpenID Provider metadata from a JSON string. The boolean parameters that are present in the JSON are
   * recorded as assigned.
   *
   * @param s the JSON string to parse
   * @return the metadata
   * @throws ParseException if the string could not be parsed to OpenID Provider metadata
   */
  public static @NonNull OIDCProviderMetadata parse(final @NonNull String s) throws ParseException {
    return parse(JSONObjectUtils.parse(s));
  }

  /**
   * Gives the metadata as a JSON object. A boolean parameter is written if, and only if, it was assigned.
   *
   * @return the JSON object
   */
  @Override
  public @NonNull JSONObject toJSONObject() {
    final JSONObject json = super.toJSONObject();
    BOOLEAN_PARAMETERS.forEach((name, parameter) -> {
      json.remove(name);
      if (this.assigned.contains(name)) {
        json.put(name, parameter.getter().test(this));
      }
    });
    // Nimbus writes the endpoint only when client_registration_types_supported contains explicit
    if (this.getFederationRegistrationEndpointURI() != null) {
      json.put(FEDERATION_REGISTRATION_ENDPOINT, this.getFederationRegistrationEndpointURI().toString());
    }
    return json;
  }

  /**
   * Gives {@code op_policy_uri}, defined by OpenID Connect Discovery 1.0, Section 3. This is what
   * {@code getPolicyURI()} gives in the Nimbus class.
   *
   * @return the URI of the OpenID Provider's policy for Relying Parties, or {@code null}
   */
  public @Nullable URI getOpPolicyURI() {
    return super.getPolicyURI();
  }

  /**
   * Sets {@code op_policy_uri}, defined by OpenID Connect Discovery 1.0, Section 3. This is what
   * {@code setPolicyURI(URI)} sets in the Nimbus class.
   *
   * @param policyURI the URI of the OpenID Provider's policy for Relying Parties, or {@code null}
   */
  public void setOpPolicyURI(final @Nullable URI policyURI) {
    super.setPolicyURI(policyURI);
  }

  /**
   * Gives {@code policy_uri}, defined by OpenID Federation 1.0, Section 5.2.2. Note that the Nimbus class gives
   * {@code op_policy_uri} here, which this class gives with {@link #getOpPolicyURI()}.
   *
   * @return the URI of the conditions and policies of the entity, or {@code null}
   * @throws IllegalArgumentException if the value is not a valid URI
   */
  @Override
  public @Nullable URI getPolicyURI() {
    return CustomParameters.getURI(this.getCustomParameters(), POLICY_URI);
  }

  /**
   * Sets {@code policy_uri}, defined by OpenID Federation 1.0, Section 5.2.2. Note that the Nimbus class sets
   * {@code op_policy_uri} here, which this class sets with {@link #setOpPolicyURI(URI)}.
   *
   * @param policyURI the URI of the conditions and policies of the entity, or {@code null}
   */
  @Override
  public void setPolicyURI(final @Nullable URI policyURI) {
    CustomParameters.setURI(this.getCustomParameters(), POLICY_URI, policyURI);
  }

  /**
   * Gives {@code organization_name} for a language. The parameter is defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @param languageTag the language tag, or {@code null} for the value without language
   * @return the organization name, or {@code null}
   */
  public @Nullable String getOrganizationName(final @Nullable LangTag languageTag) {
    return languageTag == null
        ? this.getOrganizationName()
        : CustomParameters.getString(this.getCustomParameters(), ORGANIZATION_NAME, languageTag);
  }

  /**
   * Gives all values of {@code organization_name}, with the language tag as key. The value without language has the
   * key {@code null}. The parameter is defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @return the organization names, which may be empty
   */
  public @NonNull Map<@Nullable LangTag, @NonNull String> getOrganizationNameEntries() {
    final Map<@Nullable LangTag, @NonNull String> entries = new LinkedHashMap<>();
    if (this.getOrganizationName() != null) {
      entries.put(null, this.getOrganizationName());
    }
    entries.putAll(CustomParameters.getStringEntries(this.getCustomParameters(), ORGANIZATION_NAME));
    return entries;
  }

  /**
   * Sets {@code organization_name} for a language. The parameter is defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @param organizationName the organization name, or {@code null} to remove it
   * @param languageTag the language tag, or {@code null} for the value without language
   */
  public void setOrganizationName(final @Nullable String organizationName, final @Nullable LangTag languageTag) {
    if (languageTag == null) {
      this.setOrganizationName(organizationName);
    }
    else {
      CustomParameters.set(this.getCustomParameters(), ORGANIZATION_NAME, organizationName, languageTag);
    }
  }

  /**
   * Gives {@code organization_identifier}, defined by OpenID Federation Organization Identifier Metadata Parameter
   * 1.0, Section 2.
   *
   * @return the organization identifier, or {@code null}
   */
  public @Nullable String getOrganizationIdentifier() {
    return CustomParameters.getString(this.getCustomParameters(), ORGANIZATION_IDENTIFIER);
  }

  /**
   * Sets {@code organization_identifier}, defined by OpenID Federation Organization Identifier Metadata Parameter
   * 1.0, Section 2.
   *
   * @param organizationIdentifier the organization identifier, for example, {@code urn:glue:iso6523:0007:2021006883},
   *     or {@code null} to remove it
   */
  public void setOrganizationIdentifier(final @Nullable String organizationIdentifier) {
    CustomParameters.set(this.getCustomParameters(), ORGANIZATION_IDENTIFIER, organizationIdentifier);
  }

  /**
   * Gives {@code organization_uri}, defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @return the URI of the organization's web page, or {@code null}
   * @throws IllegalArgumentException if the value is not a valid URI
   */
  public @Nullable URI getOrganizationURI() {
    return CustomParameters.getURI(this.getCustomParameters(), ORGANIZATION_URI);
  }

  /**
   * Sets {@code organization_uri}, defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @param organizationURI the URI of the organization's web page, or {@code null} to remove it
   */
  public void setOrganizationURI(final @Nullable URI organizationURI) {
    CustomParameters.setURI(this.getCustomParameters(), ORGANIZATION_URI, organizationURI);
  }

  /**
   * Gives {@code display_name}, defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @return the display name without language, or {@code null}
   */
  public @Nullable String getDisplayName() {
    return this.getDisplayName(null);
  }

  /**
   * Gives {@code display_name} for a language. The parameter is defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @param languageTag the language tag, or {@code null} for the value without language
   * @return the display name, or {@code null}
   */
  public @Nullable String getDisplayName(final @Nullable LangTag languageTag) {
    return CustomParameters.getString(this.getCustomParameters(), DISPLAY_NAME, languageTag);
  }

  /**
   * Gives all values of {@code display_name}, with the language tag as key. The value without language has the key
   * {@code null}. The parameter is defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @return the display names, which may be empty
   */
  public @NonNull Map<@Nullable LangTag, @NonNull String> getDisplayNameEntries() {
    return CustomParameters.getStringEntries(this.getCustomParameters(), DISPLAY_NAME);
  }

  /**
   * Sets {@code display_name}, defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @param displayName the display name without language, or {@code null} to remove it
   */
  public void setDisplayName(final @Nullable String displayName) {
    this.setDisplayName(displayName, null);
  }

  /**
   * Sets {@code display_name} for a language. The parameter is defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @param displayName the display name, or {@code null} to remove it
   * @param languageTag the language tag, or {@code null} for the value without language
   */
  public void setDisplayName(final @Nullable String displayName, final @Nullable LangTag languageTag) {
    CustomParameters.set(this.getCustomParameters(), DISPLAY_NAME, displayName, languageTag);
  }

  /**
   * Gives {@code description}, defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @return the description without language, or {@code null}
   */
  public @Nullable String getDescription() {
    return this.getDescription(null);
  }

  /**
   * Gives {@code description} for a language. The parameter is defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @param languageTag the language tag, or {@code null} for the value without language
   * @return the description, or {@code null}
   */
  public @Nullable String getDescription(final @Nullable LangTag languageTag) {
    return CustomParameters.getString(this.getCustomParameters(), DESCRIPTION, languageTag);
  }

  /**
   * Gives all values of {@code description}, with the language tag as key. The value without language has the key
   * {@code null}. The parameter is defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @return the descriptions, which may be empty
   */
  public @NonNull Map<@Nullable LangTag, @NonNull String> getDescriptionEntries() {
    return CustomParameters.getStringEntries(this.getCustomParameters(), DESCRIPTION);
  }

  /**
   * Sets {@code description}, defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @param description the description without language, or {@code null} to remove it
   */
  public void setDescription(final @Nullable String description) {
    this.setDescription(description, null);
  }

  /**
   * Sets {@code description} for a language. The parameter is defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @param description the description, or {@code null} to remove it
   * @param languageTag the language tag, or {@code null} for the value without language
   */
  public void setDescription(final @Nullable String description, final @Nullable LangTag languageTag) {
    CustomParameters.set(this.getCustomParameters(), DESCRIPTION, description, languageTag);
  }

  /**
   * Gives {@code keywords}, defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @return a copy of the keywords, or {@code null}
   */
  public @Nullable List<@NonNull String> getKeywords() {
    return CustomParameters.getStringList(this.getCustomParameters(), KEYWORDS);
  }

  /**
   * Sets {@code keywords}, defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @param keywords the keywords, or {@code null} to remove them
   */
  public void setKeywords(final @Nullable List<@NonNull String> keywords) {
    CustomParameters.setStringList(this.getCustomParameters(), KEYWORDS, keywords);
  }

  /**
   * Gives {@code contacts}, defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @return a copy of the contacts, or {@code null}
   */
  public @Nullable List<@NonNull String> getContacts() {
    return CustomParameters.getStringList(this.getCustomParameters(), CONTACTS);
  }

  /**
   * Sets {@code contacts}, defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @param contacts the contacts, for example, e-mail addresses, or {@code null} to remove them
   */
  public void setContacts(final @Nullable List<@NonNull String> contacts) {
    CustomParameters.setStringList(this.getCustomParameters(), CONTACTS, contacts);
  }

  /**
   * Gives {@code logo_uri}, defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @return the logo URI, or {@code null}
   * @throws IllegalArgumentException if the value is not a valid URI
   */
  public @Nullable URI getLogoURI() {
    return CustomParameters.getURI(this.getCustomParameters(), LOGO_URI);
  }

  /**
   * Sets {@code logo_uri}, defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @param logoURI the logo URI, or {@code null} to remove it
   */
  public void setLogoURI(final @Nullable URI logoURI) {
    CustomParameters.setURI(this.getCustomParameters(), LOGO_URI, logoURI);
  }

  /**
   * Gives {@code information_uri}, defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @return the URI of additional information about the entity, or {@code null}
   * @throws IllegalArgumentException if the value is not a valid URI
   */
  public @Nullable URI getInformationURI() {
    return CustomParameters.getURI(this.getCustomParameters(), INFORMATION_URI);
  }

  /**
   * Sets {@code information_uri}, defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @param informationURI the URI of additional information about the entity, or {@code null} to remove it
   */
  public void setInformationURI(final @Nullable URI informationURI) {
    CustomParameters.setURI(this.getCustomParameters(), INFORMATION_URI, informationURI);
  }

  /**
   * Gives {@code https://id.oidc.se/disco/userMessageSupported}, defined by Authentication Request Parameter
   * Extensions for the Swedish OpenID Connect Profile, Section 3.1.1.
   *
   * @return whether the user message request parameter is supported, or {@code null} if not set
   */
  public @Nullable Boolean getUserMessageSupported() {
    return CustomParameters.getBoolean(
        this.getCustomParameters(), ParameterConstants.USER_MESSAGE_SUPPORTED_PARAM_NAME);
  }

  /**
   * Sets {@code https://id.oidc.se/disco/userMessageSupported}, defined by Authentication Request Parameter
   * Extensions for the Swedish OpenID Connect Profile, Section 3.1.1.
   *
   * @param supported whether the user message request parameter is supported, or {@code null} to remove it
   */
  public void setUserMessageSupported(final @Nullable Boolean supported) {
    CustomParameters.set(this.getCustomParameters(), ParameterConstants.USER_MESSAGE_SUPPORTED_PARAM_NAME, supported);
  }

  /**
   * Gives {@code https://id.oidc.se/disco/userMessageSupportedMimeTypes}, defined by Authentication Request Parameter
   * Extensions for the Swedish OpenID Connect Profile, Section 3.1.2.
   *
   * @return a copy of the supported MIME types of user messages, or {@code null}
   */
  public @Nullable List<@NonNull String> getUserMessageSupportedMimeTypes() {
    return CustomParameters.getStringList(
        this.getCustomParameters(), ParameterConstants.USER_MESSAGE_SUPPORTED_MIMETYPES_PARAM_NAME);
  }

  /**
   * Sets {@code https://id.oidc.se/disco/userMessageSupportedMimeTypes}, defined by Authentication Request Parameter
   * Extensions for the Swedish OpenID Connect Profile, Section 3.1.2.
   *
   * @param mimeTypes the supported MIME types of user messages, or {@code null} to remove them
   */
  public void setUserMessageSupportedMimeTypes(final @Nullable List<@NonNull String> mimeTypes) {
    CustomParameters.setStringList(
        this.getCustomParameters(), ParameterConstants.USER_MESSAGE_SUPPORTED_MIMETYPES_PARAM_NAME, mimeTypes);
  }

  /**
   * Gives {@code https://id.oidc.se/disco/authnProviderSupported}, defined by Authentication Request Parameter
   * Extensions for the Swedish OpenID Connect Profile, Section 3.2.
   *
   * @return whether the requested authentication provider parameter is supported, or {@code null} if not set
   */
  public @Nullable Boolean getAuthnProviderSupported() {
    return CustomParameters.getBoolean(
        this.getCustomParameters(), ParameterConstants.REQUESTED_PROVIDER_SUPPORTED_PARAM_NAME);
  }

  /**
   * Sets {@code https://id.oidc.se/disco/authnProviderSupported}, defined by Authentication Request Parameter
   * Extensions for the Swedish OpenID Connect Profile, Section 3.2.
   *
   * @param supported whether the requested authentication provider parameter is supported, or {@code null} to remove
   *     it
   */
  public void setAuthnProviderSupported(final @Nullable Boolean supported) {
    CustomParameters.set(
        this.getCustomParameters(), ParameterConstants.REQUESTED_PROVIDER_SUPPORTED_PARAM_NAME, supported);
  }

  /**
   * Gives {@code https://id.oidc.se/disco/originalClientIdSupported}, defined by Authentication Request Parameter
   * Extensions for the Swedish OpenID Connect Profile, Section 3.3.1.
   *
   * @return whether the original client ID parameter is supported, or {@code null} if not set
   */
  public @Nullable Boolean getOriginalClientIdSupported() {
    return CustomParameters.getBoolean(
        this.getCustomParameters(), ParameterConstants.ORIGINAL_CLIENT_ID_SUPPORTED_PARAM_NAME);
  }

  /**
   * Sets {@code https://id.oidc.se/disco/originalClientIdSupported}, defined by Authentication Request Parameter
   * Extensions for the Swedish OpenID Connect Profile, Section 3.3.1.
   *
   * @param supported whether the original client ID parameter is supported, or {@code null} to remove it
   */
  public void setOriginalClientIdSupported(final @Nullable Boolean supported) {
    CustomParameters.set(
        this.getCustomParameters(), ParameterConstants.ORIGINAL_CLIENT_ID_SUPPORTED_PARAM_NAME, supported);
  }

  /**
   * Gives {@code https://id.oidc.se/disco/originalClientTokenSupported}, defined by Authentication Request Parameter
   * Extensions for the Swedish OpenID Connect Profile, Section 3.3.2.
   *
   * @return whether the original client token parameter is supported, or {@code null} if not set
   */
  public @Nullable Boolean getOriginalClientTokenSupported() {
    return CustomParameters.getBoolean(
        this.getCustomParameters(), ParameterConstants.ORIGINAL_CLIENT_TOKEN_SUPPORTED_PARAM_NAME);
  }

  /**
   * Sets {@code https://id.oidc.se/disco/originalClientTokenSupported}, defined by Authentication Request Parameter
   * Extensions for the Swedish OpenID Connect Profile, Section 3.3.2.
   *
   * @param supported whether the original client token parameter is supported, or {@code null} to remove it
   */
  public void setOriginalClientTokenSupported(final @Nullable Boolean supported) {
    CustomParameters.set(
        this.getCustomParameters(), ParameterConstants.ORIGINAL_CLIENT_TOKEN_SUPPORTED_PARAM_NAME, supported);
  }

  /**
   * Checks the types of the custom parameters that this class has getters for.
   *
   * @param parameters the custom parameters
   * @throws ParseException if a parameter has the wrong type
   */
  private static void checkCustomParameters(final @NonNull Map<String, Object> parameters) throws ParseException {
    CustomParameters.checkString(parameters, ORGANIZATION_NAME);
    CustomParameters.checkString(parameters, DISPLAY_NAME);
    CustomParameters.checkString(parameters, DESCRIPTION);
    CustomParameters.checkString(parameters, ORGANIZATION_IDENTIFIER);
    CustomParameters.checkStringList(parameters, KEYWORDS);
    CustomParameters.checkStringList(parameters, CONTACTS);
    CustomParameters.checkURI(parameters, POLICY_URI);
    CustomParameters.checkURI(parameters, LOGO_URI);
    CustomParameters.checkURI(parameters, INFORMATION_URI);
    CustomParameters.checkURI(parameters, ORGANIZATION_URI);
    CustomParameters.checkBoolean(parameters, ParameterConstants.USER_MESSAGE_SUPPORTED_PARAM_NAME);
    CustomParameters.checkStringList(parameters, ParameterConstants.USER_MESSAGE_SUPPORTED_MIMETYPES_PARAM_NAME);
    CustomParameters.checkBoolean(parameters, ParameterConstants.REQUESTED_PROVIDER_SUPPORTED_PARAM_NAME);
    CustomParameters.checkBoolean(parameters, ParameterConstants.ORIGINAL_CLIENT_ID_SUPPORTED_PARAM_NAME);
    CustomParameters.checkBoolean(parameters, ParameterConstants.ORIGINAL_CLIENT_TOKEN_SUPPORTED_PARAM_NAME);
  }

  /** {@inheritDoc} */
  @Override
  public void setSupportsRequestParam(final boolean requestParamSupported) {
    super.setSupportsRequestParam(requestParamSupported);
    this.assign("request_parameter_supported");
  }

  /** {@inheritDoc} */
  @Override
  public void setSupportsRequestURIParam(final boolean requestURIParamSupported) {
    super.setSupportsRequestURIParam(requestURIParamSupported);
    this.assign("request_uri_parameter_supported");
  }

  /** {@inheritDoc} */
  @Override
  public void setRequiresRequestURIRegistration(final boolean requireRequestURIReg) {
    super.setRequiresRequestURIRegistration(requireRequestURIReg);
    this.assign("require_request_uri_registration");
  }

  /** {@inheritDoc} */
  @Override
  public void setRequiresSignedRequestObject(final boolean requireSignedRequestObject) {
    super.setRequiresSignedRequestObject(requireSignedRequestObject);
    this.assign("require_signed_request_object");
  }

  /** {@inheritDoc} */
  @Override
  public void setSupportsAuthorizationResponseIssuerParam(final boolean authzResponseIssParameterSupported) {
    super.setSupportsAuthorizationResponseIssuerParam(authzResponseIssParameterSupported);
    this.assign("authorization_response_iss_parameter_supported");
  }

  /** {@inheritDoc} */
  @Override
  public void setSupportsTLSClientCertificateBoundAccessTokens(final boolean tlsClientCertBoundTokens) {
    super.setSupportsTLSClientCertificateBoundAccessTokens(tlsClientCertBoundTokens);
    this.assign("tls_client_certificate_bound_access_tokens");
  }

  /** {@inheritDoc} */
  @Override
  @Deprecated
  // Overridden so that the deprecated setter also records the parameter as assigned
  @SuppressWarnings({ "deprecation", "DeprecatedIsStillUsed" })
  public void setSupportsMutualTLSSenderConstrainedAccessTokens(final boolean mutualTLSSenderConstrainedAccessTokens) {
    super.setSupportsMutualTLSSenderConstrainedAccessTokens(mutualTLSSenderConstrainedAccessTokens);
    this.assign("tls_client_certificate_bound_access_tokens");
  }

  /** {@inheritDoc} */
  @Override
  public void requiresPushedAuthorizationRequests(final boolean requirePAR) {
    super.requiresPushedAuthorizationRequests(requirePAR);
    this.assign("require_pushed_authorization_requests");
  }

  /** {@inheritDoc} */
  @Override
  public void setSupportsBackChannelUserCodeParam(final boolean backChannelUserCodeSupported) {
    super.setSupportsBackChannelUserCodeParam(backChannelUserCodeSupported);
    this.assign("backchannel_user_code_parameter_supported");
  }

  /** {@inheritDoc} */
  @Override
  public void setSupportsClaimsParams(final boolean claimsParamSupported) {
    super.setSupportsClaimsParams(claimsParamSupported);
    this.assign("claims_parameter_supported");
  }

  /** {@inheritDoc} */
  @Override
  public void setSupportsFrontChannelLogout(final boolean frontChannelLogoutSupported) {
    super.setSupportsFrontChannelLogout(frontChannelLogoutSupported);
    this.assign("frontchannel_logout_supported");
  }

  /** {@inheritDoc} */
  @Override
  public void setSupportsFrontChannelLogoutSession(final boolean frontChannelLogoutSessionSupported) {
    super.setSupportsFrontChannelLogoutSession(frontChannelLogoutSessionSupported);
    this.assign("frontchannel_logout_session_supported");
  }

  /** {@inheritDoc} */
  @Override
  public void setSupportsBackChannelLogout(final boolean backChannelLogoutSupported) {
    super.setSupportsBackChannelLogout(backChannelLogoutSupported);
    this.assign("backchannel_logout_supported");
  }

  /** {@inheritDoc} */
  @Override
  public void setSupportsBackChannelLogoutSession(final boolean backChannelLogoutSessionSupported) {
    super.setSupportsBackChannelLogoutSession(backChannelLogoutSessionSupported);
    this.assign("backchannel_logout_session_supported");
  }

  /** {@inheritDoc} */
  @Override
  public void setSupportsNativeSSO(final boolean nativeSSOSupported) {
    super.setSupportsNativeSSO(nativeSSOSupported);
    this.assign("native_sso_supported");
  }

  /** {@inheritDoc} */
  @Override
  public void setSupportsVerifiedClaims(final boolean verifiedClaimsSupported) {
    super.setSupportsVerifiedClaims(verifiedClaimsSupported);
    this.assign("verified_claims_supported");
  }

  /**
   * Records a boolean parameter as assigned.
   *
   * @param name the parameter name
   */
  private void assign(final @NonNull String name) {
    // Called also from the constructor of the Nimbus class, before this class has initialized its fields
    if (this.assigned == null) {
      this.assigned = new HashSet<>();
    }
    this.assigned.add(name);
  }

  /**
   * Gives the boolean parameters, with how each is read and set.
   *
   * @return the boolean parameters
   */
  private static @NonNull Map<String, BooleanParameter> booleanParameters() {
    final Map<String, BooleanParameter> p = new LinkedHashMap<>();
    p.put("request_parameter_supported", new BooleanParameter(
        OIDCProviderMetadata::supportsRequestParam, OIDCProviderMetadata::setSupportsRequestParam));
    p.put("request_uri_parameter_supported", new BooleanParameter(
        OIDCProviderMetadata::supportsRequestURIParam, OIDCProviderMetadata::setSupportsRequestURIParam));
    p.put("require_request_uri_registration", new BooleanParameter(
        OIDCProviderMetadata::requiresRequestURIRegistration, OIDCProviderMetadata::setRequiresRequestURIRegistration));
    p.put("require_signed_request_object", new BooleanParameter(
        OIDCProviderMetadata::requiresSignedRequestObject, OIDCProviderMetadata::setRequiresSignedRequestObject));
    p.put("authorization_response_iss_parameter_supported", new BooleanParameter(
        OIDCProviderMetadata::supportsAuthorizationResponseIssuerParam,
        OIDCProviderMetadata::setSupportsAuthorizationResponseIssuerParam));
    p.put("tls_client_certificate_bound_access_tokens", new BooleanParameter(
        OIDCProviderMetadata::supportsTLSClientCertificateBoundAccessTokens,
        OIDCProviderMetadata::setSupportsTLSClientCertificateBoundAccessTokens));
    p.put("require_pushed_authorization_requests", new BooleanParameter(
        OIDCProviderMetadata::requiresPushedAuthorizationRequests,
        OIDCProviderMetadata::requiresPushedAuthorizationRequests));
    p.put("backchannel_user_code_parameter_supported", new BooleanParameter(
        OIDCProviderMetadata::supportsBackChannelUserCodeParam,
        OIDCProviderMetadata::setSupportsBackChannelUserCodeParam));
    p.put("claims_parameter_supported", new BooleanParameter(
        OIDCProviderMetadata::supportsClaimsParam, OIDCProviderMetadata::setSupportsClaimsParams));
    p.put("frontchannel_logout_supported", new BooleanParameter(
        OIDCProviderMetadata::supportsFrontChannelLogout, OIDCProviderMetadata::setSupportsFrontChannelLogout));
    p.put("frontchannel_logout_session_supported", new BooleanParameter(
        OIDCProviderMetadata::supportsFrontChannelLogoutSession,
        OIDCProviderMetadata::setSupportsFrontChannelLogoutSession));
    p.put("backchannel_logout_supported", new BooleanParameter(
        OIDCProviderMetadata::supportsBackChannelLogout, OIDCProviderMetadata::setSupportsBackChannelLogout));
    p.put("backchannel_logout_session_supported", new BooleanParameter(
        OIDCProviderMetadata::supportsBackChannelLogoutSession,
        OIDCProviderMetadata::setSupportsBackChannelLogoutSession));
    p.put("native_sso_supported", new BooleanParameter(
        OIDCProviderMetadata::supportsNativeSSO, OIDCProviderMetadata::setSupportsNativeSSO));
    p.put("verified_claims_supported", new BooleanParameter(
        OIDCProviderMetadata::supportsVerifiedClaims, OIDCProviderMetadata::setSupportsVerifiedClaims));
    return p;
  }

  /**
   * How a boolean parameter is read and set.
   *
   * @param getter reads the parameter
   * @param setter sets the parameter
   */
  private record BooleanParameter(
      @NonNull Predicate<OIDCProviderMetadata> getter,
      @NonNull BiConsumer<OIDCProviderMetadata, Boolean> setter) {
  }

}
