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
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.auth.ClientAuthenticationMethod;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.connect.sdk.SubjectType;
import net.minidev.json.JSONObject;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.net.URI;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.BiConsumer;
import java.util.function.Predicate;

/**
 * Extension of Nimbus' implementation of OpenID Connect Relying Party metadata,
 * {@link com.nimbusds.openid.connect.sdk.rp.OIDCClientMetadata}.
 * <p>
 * The default value for a parameter that is not set should be determined by the consumer of the metadata, but the
 * Nimbus class determines some defaults itself. Its {@code toJSONObject()} writes
 * {@code frontchannel_logout_session_required} and {@code backchannel_logout_session_required} as {@code false} when
 * the logout URI is set but the parameter was never set. It also leaves out the other boolean parameters when they
 * are {@code false}, since it keeps them as primitive fields and cannot tell a value that was set from a default. This
 * class keeps track of which of these parameters were set, through a setter or in the parsed JSON, and
 * {@link #toJSONObject(boolean)} writes only those.
 * </p>
 * <p>
 * The class also has getters and setters for the parameters of OpenID Federation 1.0, Section 5.2.2, that the Nimbus
 * class lacks, for {@code organization_identifier}, and for the parameters of OpenID Connect Relying Party Metadata
 * Choices 1.0, Section 2. A value for a language is held under the parameter name followed by {@code #} and the
 * language tag, for example, {@code display_name#sv}.
 * </p>
 * <p>
 * The handling of the defaults is to be removed when the Nimbus SDK handles them.
 * </p>
 *
 * @author Martin Lindström
 */
public class OIDCClientMetadata extends com.nimbusds.openid.connect.sdk.rp.OIDCClientMetadata {

  // Names of parameters held as custom fields
  private static final String ORGANIZATION_NAME = "organization_name";
  private static final String ORGANIZATION_IDENTIFIER = "organization_identifier";
  private static final String ORGANIZATION_URI = "organization_uri";
  private static final String DISPLAY_NAME = "display_name";
  private static final String DESCRIPTION = "description";
  private static final String KEYWORDS = "keywords";
  private static final String INFORMATION_URI = "information_uri";
  private static final String SUBJECT_TYPES_SUPPORTED = "subject_types_supported";
  private static final String ID_TOKEN_SIGNING_ALG_VALUES_SUPPORTED = "id_token_signing_alg_values_supported";
  private static final String ID_TOKEN_ENCRYPTION_ALG_VALUES_SUPPORTED = "id_token_encryption_alg_values_supported";
  private static final String ID_TOKEN_ENCRYPTION_ENC_VALUES_SUPPORTED = "id_token_encryption_enc_values_supported";
  private static final String USERINFO_SIGNING_ALG_VALUES_SUPPORTED = "userinfo_signing_alg_values_supported";
  private static final String USERINFO_ENCRYPTION_ALG_VALUES_SUPPORTED = "userinfo_encryption_alg_values_supported";
  private static final String USERINFO_ENCRYPTION_ENC_VALUES_SUPPORTED = "userinfo_encryption_enc_values_supported";
  private static final String REQUEST_OBJECT_SIGNING_ALG_VALUES_SUPPORTED =
      "request_object_signing_alg_values_supported";
  private static final String REQUEST_OBJECT_ENCRYPTION_ALG_VALUES_SUPPORTED =
      "request_object_encryption_alg_values_supported";
  private static final String REQUEST_OBJECT_ENCRYPTION_ENC_VALUES_SUPPORTED =
      "request_object_encryption_enc_values_supported";
  private static final String TOKEN_ENDPOINT_AUTH_METHODS_SUPPORTED = "token_endpoint_auth_methods_supported";
  private static final String TOKEN_ENDPOINT_AUTH_SIGNING_ALG_VALUES_SUPPORTED =
      "token_endpoint_auth_signing_alg_values_supported";

  /** The parameters of OpenID Connect Relying Party Metadata Choices 1.0, with how each value is parsed. */
  private static final Map<String, CustomParameters.ValueParser<?>> LIST_PARAMETERS = Map.ofEntries(
      Map.entry(SUBJECT_TYPES_SUPPORTED, SubjectType::parse),
      Map.entry(ID_TOKEN_SIGNING_ALG_VALUES_SUPPORTED, JWSAlgorithm::parse),
      Map.entry(ID_TOKEN_ENCRYPTION_ALG_VALUES_SUPPORTED, JWEAlgorithm::parse),
      Map.entry(ID_TOKEN_ENCRYPTION_ENC_VALUES_SUPPORTED, EncryptionMethod::parse),
      Map.entry(USERINFO_SIGNING_ALG_VALUES_SUPPORTED, JWSAlgorithm::parse),
      Map.entry(USERINFO_ENCRYPTION_ALG_VALUES_SUPPORTED, JWEAlgorithm::parse),
      Map.entry(USERINFO_ENCRYPTION_ENC_VALUES_SUPPORTED, EncryptionMethod::parse),
      Map.entry(REQUEST_OBJECT_SIGNING_ALG_VALUES_SUPPORTED, JWSAlgorithm::parse),
      Map.entry(REQUEST_OBJECT_ENCRYPTION_ALG_VALUES_SUPPORTED, JWEAlgorithm::parse),
      Map.entry(REQUEST_OBJECT_ENCRYPTION_ENC_VALUES_SUPPORTED, EncryptionMethod::parse),
      Map.entry(TOKEN_ENDPOINT_AUTH_METHODS_SUPPORTED, ClientAuthenticationMethod::parse),
      Map.entry(TOKEN_ENDPOINT_AUTH_SIGNING_ALG_VALUES_SUPPORTED, JWSAlgorithm::parse));

  /** The boolean parameters, with how each is read and set. */
  private static final Map<String, BooleanParameter> BOOLEAN_PARAMETERS = booleanParameters();

  /** The names of the boolean parameters that were assigned. */
  private final Set<String> assigned = new HashSet<>();

  /**
   * Default constructor.
   */
  public OIDCClientMetadata() {
  }

  /**
   * Creates an object with all parameters of the given Nimbus metadata. No boolean parameter is recorded as assigned.
   *
   * @param metadata the Nimbus metadata
   */
  private OIDCClientMetadata(final com.nimbusds.openid.connect.sdk.rp.@NonNull OIDCClientMetadata metadata) {
    super(metadata);
  }

  /**
   * Parses OpenID Connect Relying Party metadata. The boolean parameters that are present in the JSON are recorded
   * as assigned.
   *
   * @param jsonObject the JSON object to parse
   * @return the metadata
   * @throws ParseException if the JSON object could not be parsed to Relying Party metadata
   */
  public static @NonNull OIDCClientMetadata parse(final @NonNull JSONObject jsonObject) throws ParseException {
    final OIDCClientMetadata metadata =
        new OIDCClientMetadata(com.nimbusds.openid.connect.sdk.rp.OIDCClientMetadata.parse(jsonObject));
    checkCustomFields(metadata.getCustomFields());
    for (final Map.Entry<String, BooleanParameter> entry : BOOLEAN_PARAMETERS.entrySet()) {
      if (jsonObject.get(entry.getKey()) != null) {
        entry.getValue().setter().accept(metadata, JSONObjectUtils.getBoolean(jsonObject, entry.getKey()));
      }
    }
    return metadata;
  }

  /**
   * Gives the metadata as a JSON object. A boolean parameter is written if, and only if, it was assigned.
   *
   * @param includeCustomFields whether to include the custom fields
   * @return the JSON object
   */
  @Override
  public @NonNull JSONObject toJSONObject(final boolean includeCustomFields) {
    final JSONObject json = super.toJSONObject(includeCustomFields);
    BOOLEAN_PARAMETERS.forEach((name, parameter) -> {
      json.remove(name);
      if (this.assigned.contains(name)) {
        json.put(name, parameter.getter().test(this));
      }
    });
    return json;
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
        : CustomParameters.getString(this.getCustomFields(), ORGANIZATION_NAME, languageTag);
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
    entries.putAll(CustomParameters.getStringEntries(this.getCustomFields(), ORGANIZATION_NAME));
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
      CustomParameters.set(this.getCustomFields(), ORGANIZATION_NAME, organizationName, languageTag);
    }
  }

  /**
   * Gives {@code organization_identifier}, defined by OpenID Federation Organization Identifier Metadata Parameter
   * 1.0, Section 2.
   *
   * @return the organization identifier, or {@code null}
   */
  public @Nullable String getOrganizationIdentifier() {
    return CustomParameters.getString(this.getCustomFields(), ORGANIZATION_IDENTIFIER);
  }

  /**
   * Sets {@code organization_identifier}, defined by OpenID Federation Organization Identifier Metadata Parameter
   * 1.0, Section 2.
   *
   * @param organizationIdentifier the organization identifier, for example, {@code urn:glue:iso6523:0007:2021006883},
   *     or {@code null} to remove it
   */
  public void setOrganizationIdentifier(final @Nullable String organizationIdentifier) {
    CustomParameters.set(this.getCustomFields(), ORGANIZATION_IDENTIFIER, organizationIdentifier);
  }

  /**
   * Gives {@code organization_uri}, defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @return the URI of the organization's web page, or {@code null}
   * @throws IllegalArgumentException if the value is not a valid URI
   */
  public @Nullable URI getOrganizationURI() {
    return CustomParameters.getURI(this.getCustomFields(), ORGANIZATION_URI);
  }

  /**
   * Sets {@code organization_uri}, defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @param organizationURI the URI of the organization's web page, or {@code null} to remove it
   */
  public void setOrganizationURI(final @Nullable URI organizationURI) {
    CustomParameters.setURI(this.getCustomFields(), ORGANIZATION_URI, organizationURI);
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
    return CustomParameters.getString(this.getCustomFields(), DISPLAY_NAME, languageTag);
  }

  /**
   * Gives all values of {@code display_name}, with the language tag as key. The value without language has the key
   * {@code null}. The parameter is defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @return the display names, which may be empty
   */
  public @NonNull Map<@Nullable LangTag, @NonNull String> getDisplayNameEntries() {
    return CustomParameters.getStringEntries(this.getCustomFields(), DISPLAY_NAME);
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
    CustomParameters.set(this.getCustomFields(), DISPLAY_NAME, displayName, languageTag);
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
    return CustomParameters.getString(this.getCustomFields(), DESCRIPTION, languageTag);
  }

  /**
   * Gives all values of {@code description}, with the language tag as key. The value without language has the key
   * {@code null}. The parameter is defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @return the descriptions, which may be empty
   */
  public @NonNull Map<@Nullable LangTag, @NonNull String> getDescriptionEntries() {
    return CustomParameters.getStringEntries(this.getCustomFields(), DESCRIPTION);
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
    CustomParameters.set(this.getCustomFields(), DESCRIPTION, description, languageTag);
  }

  /**
   * Gives {@code keywords}, defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @return a copy of the keywords, or {@code null}
   */
  public @Nullable List<@NonNull String> getKeywords() {
    return CustomParameters.getStringList(this.getCustomFields(), KEYWORDS);
  }

  /**
   * Sets {@code keywords}, defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @param keywords the keywords, or {@code null} to remove them
   */
  public void setKeywords(final @Nullable List<@NonNull String> keywords) {
    CustomParameters.setStringList(this.getCustomFields(), KEYWORDS, keywords);
  }

  /**
   * Gives {@code information_uri}, defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @return the URI of additional information about the entity, or {@code null}
   * @throws IllegalArgumentException if the value is not a valid URI
   */
  public @Nullable URI getInformationURI() {
    return CustomParameters.getURI(this.getCustomFields(), INFORMATION_URI);
  }

  /**
   * Sets {@code information_uri}, defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @param informationURI the URI of additional information about the entity, or {@code null} to remove it
   */
  public void setInformationURI(final @Nullable URI informationURI) {
    CustomParameters.setURI(this.getCustomFields(), INFORMATION_URI, informationURI);
  }

  /**
   * Gives {@code subject_types_supported}, defined by OpenID Connect Relying Party Metadata Choices 1.0, Section 2.
   *
   * @return the subject types that the Relying Party supports, or {@code null}
   * @throws IllegalArgumentException if a value cannot be parsed
   */
  public @Nullable List<@NonNull SubjectType> getSubjectTypesSupported() {
    return CustomParameters.getList(this.getCustomFields(), SUBJECT_TYPES_SUPPORTED, SubjectType::parse);
  }

  /**
   * Sets {@code subject_types_supported}, defined by OpenID Connect Relying Party Metadata Choices 1.0, Section 2.
   *
   * @param subjectTypes the subject types that the Relying Party supports, or {@code null} to remove the parameter
   */
  public void setSubjectTypesSupported(final @Nullable List<@NonNull SubjectType> subjectTypes) {
    CustomParameters.setList(this.getCustomFields(), SUBJECT_TYPES_SUPPORTED, subjectTypes, SubjectType::toString);
  }

  /**
   * Gives {@code id_token_signing_alg_values_supported}, defined by OpenID Connect Relying Party Metadata Choices 1.0,
   * Section 2.
   *
   * @return the JWS algorithms that the Relying Party supports for signed ID tokens, or {@code null}
   * @throws IllegalArgumentException if a value cannot be parsed
   */
  public @Nullable List<@NonNull JWSAlgorithm> getIdTokenSigningAlgValuesSupported() {
    return CustomParameters.getList(this.getCustomFields(), ID_TOKEN_SIGNING_ALG_VALUES_SUPPORTED, JWSAlgorithm::parse);
  }

  /**
   * Sets {@code id_token_signing_alg_values_supported}, defined by OpenID Connect Relying Party Metadata Choices 1.0,
   * Section 2.
   *
   * @param algorithms the JWS algorithms that the Relying Party supports for signed ID tokens, or {@code null} to
   *     remove the parameter
   */
  public void setIdTokenSigningAlgValuesSupported(final @Nullable List<@NonNull JWSAlgorithm> algorithms) {
    CustomParameters.setList(
        this.getCustomFields(), ID_TOKEN_SIGNING_ALG_VALUES_SUPPORTED, algorithms, JWSAlgorithm::getName);
  }

  /**
   * Gives {@code id_token_encryption_alg_values_supported}, defined by OpenID Connect Relying Party Metadata Choices
   * 1.0, Section 2.
   *
   * @return the JWE algorithms that the Relying Party supports for encrypted ID tokens, or {@code null}
   * @throws IllegalArgumentException if a value cannot be parsed
   */
  public @Nullable List<@NonNull JWEAlgorithm> getIdTokenEncryptionAlgValuesSupported() {
    return CustomParameters.getList(
        this.getCustomFields(), ID_TOKEN_ENCRYPTION_ALG_VALUES_SUPPORTED, JWEAlgorithm::parse);
  }

  /**
   * Sets {@code id_token_encryption_alg_values_supported}, defined by OpenID Connect Relying Party Metadata Choices
   * 1.0, Section 2.
   *
   * @param algorithms the JWE algorithms that the Relying Party supports for encrypted ID tokens, or {@code null} to
   *     remove the parameter
   */
  public void setIdTokenEncryptionAlgValuesSupported(final @Nullable List<@NonNull JWEAlgorithm> algorithms) {
    CustomParameters.setList(
        this.getCustomFields(), ID_TOKEN_ENCRYPTION_ALG_VALUES_SUPPORTED, algorithms, JWEAlgorithm::getName);
  }

  /**
   * Gives {@code id_token_encryption_enc_values_supported}, defined by OpenID Connect Relying Party Metadata Choices
   * 1.0, Section 2.
   *
   * @return the JWE encryption methods that the Relying Party supports for encrypted ID tokens, or {@code null}
   * @throws IllegalArgumentException if a value cannot be parsed
   */
  public @Nullable List<@NonNull EncryptionMethod> getIdTokenEncryptionEncValuesSupported() {
    return CustomParameters.getList(
        this.getCustomFields(), ID_TOKEN_ENCRYPTION_ENC_VALUES_SUPPORTED, EncryptionMethod::parse);
  }

  /**
   * Sets {@code id_token_encryption_enc_values_supported}, defined by OpenID Connect Relying Party Metadata Choices
   * 1.0, Section 2.
   *
   * @param methods the JWE encryption methods that the Relying Party supports for encrypted ID tokens, or {@code null}
   *     to remove the parameter
   */
  public void setIdTokenEncryptionEncValuesSupported(final @Nullable List<@NonNull EncryptionMethod> methods) {
    CustomParameters.setList(
        this.getCustomFields(), ID_TOKEN_ENCRYPTION_ENC_VALUES_SUPPORTED, methods, EncryptionMethod::getName);
  }

  /**
   * Gives {@code userinfo_signing_alg_values_supported}, defined by OpenID Connect Relying Party Metadata Choices 1.0,
   * Section 2.
   *
   * @return the JWS algorithms that the Relying Party supports for signed user info responses, or {@code null}
   * @throws IllegalArgumentException if a value cannot be parsed
   */
  public @Nullable List<@NonNull JWSAlgorithm> getUserinfoSigningAlgValuesSupported() {
    return CustomParameters.getList(this.getCustomFields(), USERINFO_SIGNING_ALG_VALUES_SUPPORTED, JWSAlgorithm::parse);
  }

  /**
   * Sets {@code userinfo_signing_alg_values_supported}, defined by OpenID Connect Relying Party Metadata Choices 1.0,
   * Section 2.
   *
   * @param algorithms the JWS algorithms that the Relying Party supports for signed user info responses, or {@code
   *     null} to remove the parameter
   */
  public void setUserinfoSigningAlgValuesSupported(final @Nullable List<@NonNull JWSAlgorithm> algorithms) {
    CustomParameters.setList(
        this.getCustomFields(), USERINFO_SIGNING_ALG_VALUES_SUPPORTED, algorithms, JWSAlgorithm::getName);
  }

  /**
   * Gives {@code userinfo_encryption_alg_values_supported}, defined by OpenID Connect Relying Party Metadata Choices
   * 1.0, Section 2.
   *
   * @return the JWE algorithms that the Relying Party supports for encrypted user info responses, or {@code null}
   * @throws IllegalArgumentException if a value cannot be parsed
   */
  public @Nullable List<@NonNull JWEAlgorithm> getUserinfoEncryptionAlgValuesSupported() {
    return CustomParameters.getList(
        this.getCustomFields(), USERINFO_ENCRYPTION_ALG_VALUES_SUPPORTED, JWEAlgorithm::parse);
  }

  /**
   * Sets {@code userinfo_encryption_alg_values_supported}, defined by OpenID Connect Relying Party Metadata Choices
   * 1.0, Section 2.
   *
   * @param algorithms the JWE algorithms that the Relying Party supports for encrypted user info responses, or {@code
   *     null} to remove the parameter
   */
  public void setUserinfoEncryptionAlgValuesSupported(final @Nullable List<@NonNull JWEAlgorithm> algorithms) {
    CustomParameters.setList(
        this.getCustomFields(), USERINFO_ENCRYPTION_ALG_VALUES_SUPPORTED, algorithms, JWEAlgorithm::getName);
  }

  /**
   * Gives {@code userinfo_encryption_enc_values_supported}, defined by OpenID Connect Relying Party Metadata Choices
   * 1.0, Section 2.
   *
   * @return the JWE encryption methods that the Relying Party supports for encrypted user info responses, or {@code
   *     null}
   * @throws IllegalArgumentException if a value cannot be parsed
   */
  public @Nullable List<@NonNull EncryptionMethod> getUserinfoEncryptionEncValuesSupported() {
    return CustomParameters.getList(
        this.getCustomFields(), USERINFO_ENCRYPTION_ENC_VALUES_SUPPORTED, EncryptionMethod::parse);
  }

  /**
   * Sets {@code userinfo_encryption_enc_values_supported}, defined by OpenID Connect Relying Party Metadata Choices
   * 1.0, Section 2.
   *
   * @param methods the JWE encryption methods that the Relying Party supports for encrypted user info responses, or
   *     {@code null} to remove the parameter
   */
  public void setUserinfoEncryptionEncValuesSupported(final @Nullable List<@NonNull EncryptionMethod> methods) {
    CustomParameters.setList(
        this.getCustomFields(), USERINFO_ENCRYPTION_ENC_VALUES_SUPPORTED, methods, EncryptionMethod::getName);
  }

  /**
   * Gives {@code request_object_signing_alg_values_supported}, defined by OpenID Connect Relying Party Metadata Choices
   * 1.0, Section 2.
   *
   * @return the JWS algorithms that the Relying Party supports for signing request objects, or {@code null}
   * @throws IllegalArgumentException if a value cannot be parsed
   */
  public @Nullable List<@NonNull JWSAlgorithm> getRequestObjectSigningAlgValuesSupported() {
    return CustomParameters.getList(
        this.getCustomFields(), REQUEST_OBJECT_SIGNING_ALG_VALUES_SUPPORTED, JWSAlgorithm::parse);
  }

  /**
   * Sets {@code request_object_signing_alg_values_supported}, defined by OpenID Connect Relying Party Metadata Choices
   * 1.0, Section 2.
   *
   * @param algorithms the JWS algorithms that the Relying Party supports for signing request objects, or {@code null}
   *     to remove the parameter
   */
  public void setRequestObjectSigningAlgValuesSupported(final @Nullable List<@NonNull JWSAlgorithm> algorithms) {
    CustomParameters.setList(
        this.getCustomFields(), REQUEST_OBJECT_SIGNING_ALG_VALUES_SUPPORTED, algorithms, JWSAlgorithm::getName);
  }

  /**
   * Gives {@code request_object_encryption_alg_values_supported}, defined by OpenID Connect Relying Party Metadata
   * Choices 1.0, Section 2.
   *
   * @return the JWE algorithms that the Relying Party supports for encrypting request objects, or {@code null}
   * @throws IllegalArgumentException if a value cannot be parsed
   */
  public @Nullable List<@NonNull JWEAlgorithm> getRequestObjectEncryptionAlgValuesSupported() {
    return CustomParameters.getList(
        this.getCustomFields(), REQUEST_OBJECT_ENCRYPTION_ALG_VALUES_SUPPORTED, JWEAlgorithm::parse);
  }

  /**
   * Sets {@code request_object_encryption_alg_values_supported}, defined by OpenID Connect Relying Party Metadata
   * Choices 1.0, Section 2.
   *
   * @param algorithms the JWE algorithms that the Relying Party supports for encrypting request objects, or {@code
   *     null} to remove the parameter
   */
  public void setRequestObjectEncryptionAlgValuesSupported(final @Nullable List<@NonNull JWEAlgorithm> algorithms) {
    CustomParameters.setList(
        this.getCustomFields(), REQUEST_OBJECT_ENCRYPTION_ALG_VALUES_SUPPORTED, algorithms, JWEAlgorithm::getName);
  }

  /**
   * Gives {@code request_object_encryption_enc_values_supported}, defined by OpenID Connect Relying Party Metadata
   * Choices 1.0, Section 2.
   *
   * @return the JWE encryption methods that the Relying Party supports for encrypting request objects, or {@code null}
   * @throws IllegalArgumentException if a value cannot be parsed
   */
  public @Nullable List<@NonNull EncryptionMethod> getRequestObjectEncryptionEncValuesSupported() {
    return CustomParameters.getList(
        this.getCustomFields(), REQUEST_OBJECT_ENCRYPTION_ENC_VALUES_SUPPORTED, EncryptionMethod::parse);
  }

  /**
   * Sets {@code request_object_encryption_enc_values_supported}, defined by OpenID Connect Relying Party Metadata
   * Choices 1.0, Section 2.
   *
   * @param methods the JWE encryption methods that the Relying Party supports for encrypting request objects, or {@code
   *     null} to remove the parameter
   */
  public void setRequestObjectEncryptionEncValuesSupported(final @Nullable List<@NonNull EncryptionMethod> methods) {
    CustomParameters.setList(
        this.getCustomFields(), REQUEST_OBJECT_ENCRYPTION_ENC_VALUES_SUPPORTED, methods, EncryptionMethod::getName);
  }

  /**
   * Gives {@code token_endpoint_auth_methods_supported}, defined by OpenID Connect Relying Party Metadata Choices 1.0,
   * Section 2.
   *
   * @return the client authentication methods that the Relying Party supports at the token endpoint, or {@code null}
   * @throws IllegalArgumentException if a value cannot be parsed
   */
  public @Nullable List<@NonNull ClientAuthenticationMethod> getTokenEndpointAuthMethodsSupported() {
    return CustomParameters.getList(
        this.getCustomFields(), TOKEN_ENDPOINT_AUTH_METHODS_SUPPORTED, ClientAuthenticationMethod::parse);
  }

  /**
   * Sets {@code token_endpoint_auth_methods_supported}, defined by OpenID Connect Relying Party Metadata Choices 1.0,
   * Section 2.
   *
   * @param methods the client authentication methods that the Relying Party supports at the token endpoint, or {@code
   *     null} to remove the parameter
   */
  public void setTokenEndpointAuthMethodsSupported(final @Nullable List<@NonNull ClientAuthenticationMethod> methods) {
    CustomParameters.setList(
        this.getCustomFields(), TOKEN_ENDPOINT_AUTH_METHODS_SUPPORTED, methods, ClientAuthenticationMethod::getValue);
  }

  /**
   * Gives {@code token_endpoint_auth_signing_alg_values_supported}, defined by OpenID Connect Relying Party Metadata
   * Choices 1.0, Section 2.
   *
   * @return the JWS algorithms that the Relying Party supports for signing the JWT used for client authentication at
   *     the token endpoint, or {@code null}
   * @throws IllegalArgumentException if a value cannot be parsed
   */
  public @Nullable List<@NonNull JWSAlgorithm> getTokenEndpointAuthSigningAlgValuesSupported() {
    return CustomParameters.getList(
        this.getCustomFields(), TOKEN_ENDPOINT_AUTH_SIGNING_ALG_VALUES_SUPPORTED, JWSAlgorithm::parse);
  }

  /**
   * Sets {@code token_endpoint_auth_signing_alg_values_supported}, defined by OpenID Connect Relying Party Metadata
   * Choices 1.0, Section 2.
   *
   * @param algorithms the JWS algorithms that the Relying Party supports for signing the JWT used for client
   *     authentication at the token endpoint, or {@code null} to remove the parameter
   */
  public void setTokenEndpointAuthSigningAlgValuesSupported(final @Nullable List<@NonNull JWSAlgorithm> algorithms) {
    CustomParameters.setList(
        this.getCustomFields(), TOKEN_ENDPOINT_AUTH_SIGNING_ALG_VALUES_SUPPORTED, algorithms, JWSAlgorithm::getName);
  }

  /**
   * Checks the types of the custom fields that this class has getters for.
   *
   * @param fields the custom fields
   * @throws ParseException if a field has the wrong type
   */
  private static void checkCustomFields(final @NonNull Map<String, Object> fields) throws ParseException {
    CustomParameters.checkString(fields, ORGANIZATION_NAME);
    CustomParameters.checkString(fields, DISPLAY_NAME);
    CustomParameters.checkString(fields, DESCRIPTION);
    CustomParameters.checkString(fields, ORGANIZATION_IDENTIFIER);
    CustomParameters.checkStringList(fields, KEYWORDS);
    CustomParameters.checkURI(fields, INFORMATION_URI);
    CustomParameters.checkURI(fields, ORGANIZATION_URI);
    for (final Map.Entry<String, CustomParameters.ValueParser<?>> entry : LIST_PARAMETERS.entrySet()) {
      CustomParameters.checkList(fields, entry.getKey(), entry.getValue());
    }
  }

  /** {@inheritDoc} */
  @Override
  public void setTLSClientCertificateBoundAccessTokens(final boolean tlsClientCertBoundTokens) {
    super.setTLSClientCertificateBoundAccessTokens(tlsClientCertBoundTokens);
    this.assigned.add("tls_client_certificate_bound_access_tokens");
  }

  /** {@inheritDoc} */
  @Override
  @Deprecated
  // Overridden so that the deprecated setter also records the parameter as assigned
  @SuppressWarnings({"deprecation", "DeprecatedIsStillUsed"})
  public void setMutualTLSSenderConstrainedAccessTokens(final boolean tlsSenderAccessTokens) {
    super.setMutualTLSSenderConstrainedAccessTokens(tlsSenderAccessTokens);
    this.assigned.add("tls_client_certificate_bound_access_tokens");
  }

  /** {@inheritDoc} */
  @Override
  public void setDPoPBoundAccessTokens(final boolean dPoPBoundAccessTokens) {
    super.setDPoPBoundAccessTokens(dPoPBoundAccessTokens);
    this.assigned.add("dpop_bound_access_tokens");
  }

  /** {@inheritDoc} */
  @Override
  public void requiresPushedAuthorizationRequests(final boolean requirePAR) {
    super.requiresPushedAuthorizationRequests(requirePAR);
    this.assigned.add("require_pushed_authorization_requests");
  }

  /** {@inheritDoc} */
  @Override
  public void setSupportsBackChannelUserCodeParam(final boolean backChannelUserCodeParam) {
    super.setSupportsBackChannelUserCodeParam(backChannelUserCodeParam);
    this.assigned.add("backchannel_user_code_parameter");
  }

  /** {@inheritDoc} */
  @Override
  public void requiresAuthTime(final boolean requiresAuthTime) {
    super.requiresAuthTime(requiresAuthTime);
    this.assigned.add("require_auth_time");
  }

  /** {@inheritDoc} */
  @Override
  public void requiresFrontChannelLogoutSession(final boolean requiresSession) {
    super.requiresFrontChannelLogoutSession(requiresSession);
    this.assigned.add("frontchannel_logout_session_required");
  }

  /** {@inheritDoc} */
  @Override
  public void requiresBackChannelLogoutSession(final boolean requiresSession) {
    super.requiresBackChannelLogoutSession(requiresSession);
    this.assigned.add("backchannel_logout_session_required");
  }

  /**
   * Gives the boolean parameters, with how each is read and set.
   *
   * @return the boolean parameters
   */
  private static @NonNull Map<String, BooleanParameter> booleanParameters() {
    final Map<String, BooleanParameter> p = new LinkedHashMap<>();
    p.put("tls_client_certificate_bound_access_tokens", new BooleanParameter(
        OIDCClientMetadata::getTLSClientCertificateBoundAccessTokens,
        OIDCClientMetadata::setTLSClientCertificateBoundAccessTokens));
    p.put("dpop_bound_access_tokens", new BooleanParameter(
        OIDCClientMetadata::getDPoPBoundAccessTokens, OIDCClientMetadata::setDPoPBoundAccessTokens));
    p.put("require_pushed_authorization_requests", new BooleanParameter(
        OIDCClientMetadata::requiresPushedAuthorizationRequests,
        OIDCClientMetadata::requiresPushedAuthorizationRequests));
    p.put("backchannel_user_code_parameter", new BooleanParameter(
        OIDCClientMetadata::supportsBackChannelUserCodeParam, OIDCClientMetadata::setSupportsBackChannelUserCodeParam));
    p.put("require_auth_time", new BooleanParameter(
        OIDCClientMetadata::requiresAuthTime, OIDCClientMetadata::requiresAuthTime));
    p.put("frontchannel_logout_session_required", new BooleanParameter(
        OIDCClientMetadata::requiresFrontChannelLogoutSession, OIDCClientMetadata::requiresFrontChannelLogoutSession));
    p.put("backchannel_logout_session_required", new BooleanParameter(
        OIDCClientMetadata::requiresBackChannelLogoutSession, OIDCClientMetadata::requiresBackChannelLogoutSession));
    return p;
  }

  /**
   * How a boolean parameter is read and set.
   *
   * @param getter reads the parameter
   * @param setter sets the parameter
   */
  private record BooleanParameter(
      @NonNull Predicate<OIDCClientMetadata> getter,
      @NonNull BiConsumer<OIDCClientMetadata, Boolean> setter) {
  }

}
