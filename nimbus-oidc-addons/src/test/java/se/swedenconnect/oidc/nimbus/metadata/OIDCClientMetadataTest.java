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
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.URI;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link OIDCClientMetadata}.
 *
 * @author Martin Lindström
 */
class OIDCClientMetadataTest {

  private static final Set<String> BOOLEAN_PARAMETERS = Set.of(
      "tls_client_certificate_bound_access_tokens", "dpop_bound_access_tokens",
      "require_pushed_authorization_requests", "backchannel_user_code_parameter", "require_auth_time",
      "frontchannel_logout_session_required", "backchannel_logout_session_required");

  @Test
  void parseAndWriteGivesTheSameJson() throws Exception {
    final JSONObject json = OIDCProviderMetadataTest.load("/rp-metadata.json");
    BOOLEAN_PARAMETERS.forEach(name -> json.put(name, true));

    final OIDCClientMetadata metadata = OIDCClientMetadata.parse(json);
    assertThat(written(metadata)).isEqualTo(json);
    assertThat(metadata.getCustomField("custom_field")).isEqualTo("custom value");
  }

  @Test
  void parseAndWriteGivesTheSameJsonWithFalseValues() throws Exception {
    final JSONObject json = OIDCProviderMetadataTest.load("/rp-metadata.json");
    BOOLEAN_PARAMETERS.forEach(name -> json.put(name, false));
    assertThat(written(OIDCClientMetadata.parse(json))).isEqualTo(json);
  }

  @Test
  void parseAndWriteWithoutBooleanParameters() throws Exception {
    final JSONObject json = OIDCProviderMetadataTest.load("/rp-metadata.json");
    assertThat(written(OIDCClientMetadata.parse(json))).isEqualTo(json);
  }

  @Test
  void defaultConstructorAssignsNoBooleanParameter() {
    assertThat(new OIDCClientMetadata().toJSONObject().keySet()).doesNotContainAnyElementsOf(BOOLEAN_PARAMETERS);
  }

  @Test
  @SuppressWarnings("deprecation")
  void settersAssignBooleanParameters() {
    final OIDCClientMetadata metadata = new OIDCClientMetadata();
    metadata.requiresAuthTime(false);
    metadata.setMutualTLSSenderConstrainedAccessTokens(false);
    metadata.setDPoPBoundAccessTokens(true);

    assertThat(metadata.toJSONObject())
        .containsEntry("require_auth_time", false)
        .containsEntry("tls_client_certificate_bound_access_tokens", false)
        .containsEntry("dpop_bound_access_tokens", true)
        .doesNotContainKey("frontchannel_logout_session_required");
  }

  @Test
  void gettersGiveTheParsedValues() throws Exception {
    final OIDCClientMetadata metadata = OIDCClientMetadata.parse(OIDCProviderMetadataTest.load("/rp-metadata.json"));

    assertThat(metadata.getOrganizationName()).isEqualTo("Example AB");
    assertThat(metadata.getOrganizationName(new LangTag("sv"))).isEqualTo("Exempel AB");
    assertThat(metadata.getOrganizationNameEntries())
        .containsEntry(null, "Example AB")
        .containsEntry(new LangTag("sv"), "Exempel AB")
        .hasSize(2);
    assertThat(metadata.getOrganizationIdentifier()).isEqualTo("urn:glue:iso6523:0007:2021006883");
    assertThat(metadata.getOrganizationURI()).isEqualTo(URI.create("https://www.example.com"));
    assertThat(metadata.getDisplayName()).isEqualTo("Example");
    assertThat(metadata.getDisplayName(new LangTag("sv"))).isEqualTo("Exempel");
    assertThat(metadata.getDisplayNameEntries()).hasSize(2);
    assertThat(metadata.getDescription()).isEqualTo("An example");
    assertThat(metadata.getDescription(new LangTag("sv"))).isEqualTo("Ett exempel");
    assertThat(metadata.getDescriptionEntries()).hasSize(2);
    assertThat(metadata.getKeywords()).containsExactly("example", "test");
    assertThat(metadata.getInformationURI()).isEqualTo(URI.create("https://www.example.com/info"));
    assertThat(metadata.getSubjectTypesSupported()).containsExactly(SubjectType.PAIRWISE, SubjectType.PUBLIC);
    assertThat(metadata.getIdTokenSigningAlgValuesSupported()).containsExactly(JWSAlgorithm.RS256, JWSAlgorithm.ES256);
    assertThat(metadata.getIdTokenEncryptionAlgValuesSupported())
        .containsExactly(JWEAlgorithm.RSA_OAEP_256, JWEAlgorithm.ECDH_ES);
    assertThat(metadata.getIdTokenEncryptionEncValuesSupported())
        .containsExactly(EncryptionMethod.A256GCM, EncryptionMethod.A128GCM);
    assertThat(metadata.getUserinfoSigningAlgValuesSupported()).containsExactly(JWSAlgorithm.RS256);
    assertThat(metadata.getUserinfoEncryptionAlgValuesSupported()).containsExactly(JWEAlgorithm.ECDH_ES);
    assertThat(metadata.getUserinfoEncryptionEncValuesSupported()).containsExactly(EncryptionMethod.A128GCM);
    assertThat(metadata.getRequestObjectSigningAlgValuesSupported())
        .containsExactly(JWSAlgorithm.ES256, JWSAlgorithm.RS256);
    assertThat(metadata.getRequestObjectEncryptionAlgValuesSupported()).containsExactly(JWEAlgorithm.RSA_OAEP_256);
    assertThat(metadata.getRequestObjectEncryptionEncValuesSupported()).containsExactly(EncryptionMethod.A256GCM);
    assertThat(metadata.getTokenEndpointAuthMethodsSupported())
        .containsExactly(ClientAuthenticationMethod.PRIVATE_KEY_JWT, ClientAuthenticationMethod.CLIENT_SECRET_BASIC);
    assertThat(metadata.getTokenEndpointAuthSigningAlgValuesSupported()).containsExactly(JWSAlgorithm.ES256);
  }

  @Test
  void metadataChoicesGettersGiveNullWhenNotSet() {
    final OIDCClientMetadata metadata = new OIDCClientMetadata();
    assertThat(metadata.getSubjectTypesSupported()).isNull();
    assertThat(metadata.getIdTokenSigningAlgValuesSupported()).isNull();
    assertThat(metadata.getTokenEndpointAuthMethodsSupported()).isNull();
  }

  @Test
  void metadataChoicesSettersWriteTheParameters() throws Exception {
    final OIDCClientMetadata metadata = new OIDCClientMetadata();
    metadata.setSubjectTypesSupported(List.of(SubjectType.PAIRWISE, SubjectType.PUBLIC));
    metadata.setIdTokenSigningAlgValuesSupported(List.of(JWSAlgorithm.RS256, JWSAlgorithm.ES256));
    metadata.setIdTokenEncryptionAlgValuesSupported(List.of(JWEAlgorithm.RSA_OAEP_256, JWEAlgorithm.ECDH_ES));
    metadata.setIdTokenEncryptionEncValuesSupported(List.of(EncryptionMethod.A256GCM, EncryptionMethod.A128GCM));
    metadata.setUserinfoSigningAlgValuesSupported(List.of(JWSAlgorithm.RS256));
    metadata.setUserinfoEncryptionAlgValuesSupported(List.of(JWEAlgorithm.ECDH_ES));
    metadata.setUserinfoEncryptionEncValuesSupported(List.of(EncryptionMethod.A128GCM));
    metadata.setRequestObjectSigningAlgValuesSupported(List.of(JWSAlgorithm.ES256, JWSAlgorithm.RS256));
    metadata.setRequestObjectEncryptionAlgValuesSupported(List.of(JWEAlgorithm.RSA_OAEP_256));
    metadata.setRequestObjectEncryptionEncValuesSupported(List.of(EncryptionMethod.A256GCM));
    metadata.setTokenEndpointAuthMethodsSupported(
        List.of(ClientAuthenticationMethod.PRIVATE_KEY_JWT, ClientAuthenticationMethod.CLIENT_SECRET_BASIC));
    metadata.setTokenEndpointAuthSigningAlgValuesSupported(List.of(JWSAlgorithm.ES256));

    final JSONObject expected = OIDCProviderMetadataTest.load("/rp-metadata.json");
    expected.keySet().removeIf(name -> !name.endsWith("_values_supported") && !name.endsWith("_methods_supported")
        && !name.equals("subject_types_supported"));
    assertThat(written(metadata)).isEqualTo(expected);

    metadata.setIdTokenSigningAlgValuesSupported(null);
    assertThat(written(metadata)).doesNotContainKey("id_token_signing_alg_values_supported");
  }

  @Test
  void settersWriteTheParameters() throws Exception {
    final OIDCClientMetadata metadata = new OIDCClientMetadata();
    metadata.setOrganizationName("Example AB", null);
    metadata.setOrganizationName("Exempel AB", new LangTag("sv"));
    metadata.setOrganizationIdentifier("urn:glue:iso6523:0007:2021006883");
    metadata.setOrganizationURI(URI.create("https://www.example.com"));
    metadata.setDisplayName("Example");
    metadata.setDisplayName("Exempel", new LangTag("sv"));
    metadata.setDescription("An example");
    metadata.setDescription("Ett exempel", new LangTag("sv"));
    metadata.setKeywords(List.of("example", "test"));
    metadata.setInformationURI(URI.create("https://www.example.com/info"));

    final JSONObject expected = new JSONObject();
    expected.put("organization_name", "Example AB");
    expected.put("organization_name#sv", "Exempel AB");
    expected.put("organization_identifier", "urn:glue:iso6523:0007:2021006883");
    expected.put("organization_uri", "https://www.example.com");
    expected.put("display_name", "Example");
    expected.put("display_name#sv", "Exempel");
    expected.put("description", "An example");
    expected.put("description#sv", "Ett exempel");
    expected.put("keywords", List.of("example", "test"));
    expected.put("information_uri", "https://www.example.com/info");
    assertThat(written(metadata)).isEqualTo(expected);

    metadata.setDisplayName(null, new LangTag("sv"));
    metadata.setKeywords(null);
    assertThat(written(metadata)).doesNotContainKeys("display_name#sv", "keywords").containsKey("display_name");
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "{\"display_name\": 1}",
      "{\"description#sv\": true}",
      "{\"organization_name#\": \"Exempel AB\"}",
      "{\"organization_identifier\": 1}",
      "{\"keywords\": [1]}",
      "{\"information_uri\": \"not a uri\"}",
      "{\"organization_uri\": 1}",
      "{\"subject_types_supported\": [\"unknown\"]}",
      "{\"subject_types_supported\": \"public\"}",
      "{\"id_token_signing_alg_values_supported\": [1]}",
      "{\"token_endpoint_auth_methods_supported\": \"private_key_jwt\"}"
  })
  void invalidCustomFieldFails(final String field) throws Exception {
    final JSONObject json = JSONObjectUtils.parse(field);
    assertThatThrownBy(() -> OIDCClientMetadata.parse(json)).isInstanceOf(ParseException.class);
  }

  @Test
  void invalidBooleanValueFails() {
    final JSONObject json = new JSONObject();
    json.put("redirect_uris", List.of("https://rp.example.com/cb"));
    json.put("require_auth_time", "yes");
    assertThatThrownBy(() -> OIDCClientMetadata.parse(json)).isInstanceOf(ParseException.class);
  }

  /**
   * Gives the JSON of the metadata as it is read after it has been written. JSON numbers are then compared by value,
   * since Nimbus writes {@code default_max_age} as an {@code Integer} and the parser reads it as a {@code Long}.
   */
  private static JSONObject written(final OIDCClientMetadata metadata) throws ParseException {
    return JSONObjectUtils.parse(metadata.toJSONObject().toJSONString());
  }

}
