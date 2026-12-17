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

import com.nimbusds.langtag.LangTag;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.util.JSONObjectUtils;
import com.nimbusds.openid.connect.sdk.SubjectType;
import net.minidev.json.JSONObject;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Objects;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link OIDCProviderMetadata}.
 *
 * @author Martin Lindström
 */
class OIDCProviderMetadataTest {

  private static final Set<String> BOOLEAN_PARAMETERS = Set.of(
      "request_parameter_supported", "request_uri_parameter_supported", "require_request_uri_registration",
      "require_signed_request_object", "authorization_response_iss_parameter_supported",
      "tls_client_certificate_bound_access_tokens", "require_pushed_authorization_requests",
      "backchannel_user_code_parameter_supported", "claims_parameter_supported", "frontchannel_logout_supported",
      "frontchannel_logout_session_supported", "backchannel_logout_supported", "backchannel_logout_session_supported",
      "native_sso_supported", "verified_claims_supported");

  @Test
  void copiesEveryParameterThatNimbusKnows() {
    // Fails when a Nimbus upgrade adds a parameter that parse() does not copy
    assertThat(OIDCProviderMetadata.COPIED_PARAMETER_NAMES)
        .containsExactlyInAnyOrderElementsOf(
            com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata.getRegisteredParameterNames());
  }

  @Test
  void parseAndWriteGivesTheSameJson() throws Exception {
    final JSONObject json = load("/op-metadata.json");
    BOOLEAN_PARAMETERS.forEach(name -> json.put(name, true));

    final OIDCProviderMetadata metadata = OIDCProviderMetadata.parse(json);
    assertThat(metadata.toJSONObject()).isEqualTo(json);
    assertThat(OIDCProviderMetadata.parse(json.toJSONString()).toJSONObject()).isEqualTo(json);
    assertThat(metadata.getCustomParameter("custom_parameter")).isEqualTo("custom value");
  }

  @Test
  void parseAndWriteGivesTheSameJsonWithFalseValues() throws Exception {
    final JSONObject json = minimal();
    BOOLEAN_PARAMETERS.forEach(name -> json.put(name, false));
    assertThat(OIDCProviderMetadata.parse(json).toJSONObject()).isEqualTo(json);
  }

  @Test
  void parseAndWriteWithoutBooleanParameters() throws Exception {
    final JSONObject json = minimal();
    final OIDCProviderMetadata metadata = OIDCProviderMetadata.parse(json);
    assertThat(metadata.toJSONObject()).isEqualTo(json);

    // The Nimbus default is still given by the getter
    assertThat(metadata.supportsRequestURIParam()).isTrue();
  }

  @Test
  void federationRegistrationEndpointIsKeptWithoutExplicitRegistration() throws Exception {
    final JSONObject json = minimal();
    json.put("federation_registration_endpoint", "https://op.example.com/fedreg");
    assertThat(OIDCProviderMetadata.parse(json).toJSONObject()).isEqualTo(json);

    json.put("client_registration_types_supported", List.of("automatic"));
    assertThat(OIDCProviderMetadata.parse(json).toJSONObject()).isEqualTo(json);

    final OIDCProviderMetadata metadata = new OIDCProviderMetadata(
        new Issuer("https://op.example.com"), List.of(SubjectType.PUBLIC), URI.create("https://op.example.com/jwks"));
    metadata.setFederationRegistrationEndpointURI(URI.create("https://op.example.com/fedreg"));
    assertThat(metadata.toJSONObject())
        .containsEntry("federation_registration_endpoint", "https://op.example.com/fedreg");
  }

  @Test
  void constructorAssignsNoBooleanParameter() {
    final OIDCProviderMetadata metadata = new OIDCProviderMetadata(
        new Issuer("https://op.example.com"), List.of(SubjectType.PUBLIC), URI.create("https://op.example.com/jwks"));
    assertThat(metadata.toJSONObject().keySet()).doesNotContainAnyElementsOf(BOOLEAN_PARAMETERS);

    final OIDCProviderMetadata federation = new OIDCProviderMetadata(new Issuer("https://op.example.com"),
        List.of(SubjectType.PUBLIC), null, null, URI.create("https://op.example.com/signed-jwks"), null);
    assertThat(federation.toJSONObject().keySet()).doesNotContainAnyElementsOf(BOOLEAN_PARAMETERS);
  }

  @Test
  @SuppressWarnings("deprecation")
  void settersAssignBooleanParameters() {
    final OIDCProviderMetadata metadata = new OIDCProviderMetadata(
        new Issuer("https://op.example.com"), List.of(SubjectType.PUBLIC), URI.create("https://op.example.com/jwks"));
    metadata.setSupportsClaimsParams(false);
    metadata.setSupportsRequestURIParam(false);
    metadata.setSupportsMutualTLSSenderConstrainedAccessTokens(false);
    metadata.requiresPushedAuthorizationRequests(true);

    assertThat(metadata.toJSONObject())
        .containsEntry("claims_parameter_supported", false)
        .containsEntry("request_uri_parameter_supported", false)
        .containsEntry("tls_client_certificate_bound_access_tokens", false)
        .containsEntry("require_pushed_authorization_requests", true)
        .doesNotContainKey("request_parameter_supported");
  }

  @Test
  void gettersGiveTheParsedValues() throws Exception {
    final OIDCProviderMetadata metadata = OIDCProviderMetadata.parse(load("/op-metadata.json"));

    assertThat(metadata.getPolicyURI()).isEqualTo(URI.create("https://www.example.com/policy"));
    assertThat(metadata.getOpPolicyURI()).isEqualTo(URI.create(
        (String) load("/op-metadata.json").get("op_policy_uri")));
    assertThat(metadata.getOrganizationName()).isEqualTo("Example AB");
    assertThat(metadata.getOrganizationName(null)).isEqualTo("Example AB");
    assertThat(metadata.getOrganizationName(new LangTag("sv"))).isEqualTo("Exempel AB");
    assertThat(metadata.getOrganizationNameEntries())
        .containsEntry(null, "Example AB")
        .containsEntry(new LangTag("sv"), "Exempel AB")
        .hasSize(2);
    assertThat(metadata.getOrganizationIdentifier()).isEqualTo("urn:glue:iso6523:0007:2021006883");
    assertThat(metadata.getOrganizationURI()).isEqualTo(URI.create("https://www.example.com"));
    assertThat(metadata.getDisplayName()).isEqualTo("Example");
    assertThat(metadata.getDisplayName(new LangTag("sv"))).isEqualTo("Exempel");
    assertThat(metadata.getDisplayName(new LangTag("en"))).isNull();
    assertThat(metadata.getDisplayNameEntries())
        .containsEntry(null, "Example")
        .containsEntry(new LangTag("sv"), "Exempel")
        .hasSize(2);
    assertThat(metadata.getDescription()).isEqualTo("An example");
    assertThat(metadata.getDescription(new LangTag("sv"))).isEqualTo("Ett exempel");
    assertThat(metadata.getDescriptionEntries()).hasSize(2);
    assertThat(metadata.getKeywords()).containsExactly("example", "test");
    assertThat(metadata.getContacts()).containsExactly("info@example.com");
    assertThat(metadata.getLogoURI()).isEqualTo(URI.create("https://www.example.com/logo.png"));
    assertThat(metadata.getInformationURI()).isEqualTo(URI.create("https://www.example.com/info"));
    assertThat(metadata.getUserMessageSupported()).isTrue();
    assertThat(metadata.getUserMessageSupportedMimeTypes()).containsExactly("text/plain", "text/markdown");
    assertThat(metadata.getAuthnProviderSupported()).isFalse();
    assertThat(metadata.getOriginalClientIdSupported()).isTrue();
    assertThat(metadata.getOriginalClientTokenSupported()).isFalse();
  }

  @Test
  void gettersGiveNullWhenNotSet() throws Exception {
    final OIDCProviderMetadata metadata = OIDCProviderMetadata.parse(minimal());
    assertThat(metadata.getPolicyURI()).isNull();
    assertThat(metadata.getOpPolicyURI()).isNull();
    assertThat(metadata.getOrganizationName(new LangTag("sv"))).isNull();
    assertThat(metadata.getOrganizationNameEntries()).isEmpty();
    assertThat(metadata.getOrganizationIdentifier()).isNull();
    assertThat(metadata.getDisplayName()).isNull();
    assertThat(metadata.getDisplayNameEntries()).isEmpty();
    assertThat(metadata.getDescriptionEntries()).isEmpty();
    assertThat(metadata.getKeywords()).isNull();
    assertThat(metadata.getContacts()).isNull();
    assertThat(metadata.getLogoURI()).isNull();
    assertThat(metadata.getUserMessageSupported()).isNull();
    assertThat(metadata.getUserMessageSupportedMimeTypes()).isNull();
    assertThat(metadata.getAuthnProviderSupported()).isNull();
    assertThat(metadata.getOriginalClientIdSupported()).isNull();
    assertThat(metadata.getOriginalClientTokenSupported()).isNull();
  }

  @Test
  void settersWriteTheParameters() throws Exception {
    final OIDCProviderMetadata metadata = OIDCProviderMetadata.parse(minimal());
    metadata.setPolicyURI(URI.create("https://www.example.com/policy"));
    metadata.setOpPolicyURI(URI.create("https://op.example.com/policy"));
    metadata.setOrganizationName("Example AB", null);
    metadata.setOrganizationName("Exempel AB", new LangTag("sv"));
    metadata.setOrganizationIdentifier("urn:glue:iso6523:0007:2021006883");
    metadata.setOrganizationURI(URI.create("https://www.example.com"));
    metadata.setDisplayName("Example");
    metadata.setDisplayName("Exempel", new LangTag("sv"));
    metadata.setDescription("An example");
    metadata.setDescription("Ett exempel", new LangTag("sv"));
    metadata.setKeywords(List.of("example", "test"));
    metadata.setContacts(List.of("info@example.com"));
    metadata.setLogoURI(URI.create("https://www.example.com/logo.png"));
    metadata.setInformationURI(URI.create("https://www.example.com/info"));
    metadata.setUserMessageSupported(true);
    metadata.setUserMessageSupportedMimeTypes(List.of("text/plain", "text/markdown"));
    metadata.setAuthnProviderSupported(false);
    metadata.setOriginalClientIdSupported(true);
    metadata.setOriginalClientTokenSupported(false);

    final JSONObject expected = minimal();
    expected.put("policy_uri", "https://www.example.com/policy");
    expected.put("op_policy_uri", "https://op.example.com/policy");
    expected.put("organization_name", "Example AB");
    expected.put("organization_name#sv", "Exempel AB");
    expected.put("organization_identifier", "urn:glue:iso6523:0007:2021006883");
    expected.put("organization_uri", "https://www.example.com");
    expected.put("display_name", "Example");
    expected.put("display_name#sv", "Exempel");
    expected.put("description", "An example");
    expected.put("description#sv", "Ett exempel");
    expected.put("keywords", List.of("example", "test"));
    expected.put("contacts", List.of("info@example.com"));
    expected.put("logo_uri", "https://www.example.com/logo.png");
    expected.put("information_uri", "https://www.example.com/info");
    expected.put("https://id.oidc.se/disco/userMessageSupported", true);
    expected.put("https://id.oidc.se/disco/userMessageSupportedMimeTypes", List.of("text/plain", "text/markdown"));
    expected.put("https://id.oidc.se/disco/authnProviderSupported", false);
    expected.put("https://id.oidc.se/disco/originalClientIdSupported", true);
    expected.put("https://id.oidc.se/disco/originalClientTokenSupported", false);
    assertThat(JSONObjectUtils.parse(metadata.toJSONObject().toJSONString())).isEqualTo(expected);
  }

  @Test
  void settingNullRemovesTheParameter() throws Exception {
    final OIDCProviderMetadata metadata = OIDCProviderMetadata.parse(load("/op-metadata.json"));
    metadata.setPolicyURI(null);
    metadata.setOrganizationName(null, new LangTag("sv"));
    metadata.setDisplayName(null);
    metadata.setDisplayName(null, new LangTag("sv"));
    metadata.setKeywords(null);
    metadata.setUserMessageSupported(null);

    assertThat(metadata.toJSONObject())
        .doesNotContainKeys("policy_uri", "organization_name#sv", "display_name", "display_name#sv", "keywords",
            "https://id.oidc.se/disco/userMessageSupported")
        .containsKeys("op_policy_uri", "organization_name");
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "{\"display_name\": 1}",
      "{\"display_name#sv\": true}",
      "{\"display_name#\": \"Exempel\"}",
      "{\"organization_name#sv\": 1}",
      "{\"organization_identifier\": 1}",
      "{\"keywords\": \"example\"}",
      "{\"contacts\": [1]}",
      "{\"policy_uri\": 1}",
      "{\"logo_uri\": \"not a uri\"}",
      "{\"https://id.oidc.se/disco/userMessageSupported\": \"yes\"}",
      "{\"https://id.oidc.se/disco/userMessageSupportedMimeTypes\": \"text/plain\"}"
  })
  void invalidCustomParameterFails(final String parameter) throws Exception {
    final JSONObject json = minimal();
    json.putAll(JSONObjectUtils.parse(parameter));
    assertThatThrownBy(() -> OIDCProviderMetadata.parse(json)).isInstanceOf(ParseException.class);
  }

  @Test
  void invalidBooleanValueFails() {
    final JSONObject json = minimal();
    json.put("claims_parameter_supported", "yes");
    assertThatThrownBy(() -> OIDCProviderMetadata.parse(json)).isInstanceOf(ParseException.class);
  }

  @Test
  void invalidMetadataFails() {
    final JSONObject json = minimal();
    json.remove("issuer");
    assertThatThrownBy(() -> OIDCProviderMetadata.parse(json)).isInstanceOf(ParseException.class);
  }

  private static JSONObject minimal() {
    final JSONObject json = new JSONObject();
    json.put("issuer", "https://op.example.com");
    json.put("subject_types_supported", List.of("public"));
    json.put("jwks_uri", "https://op.example.com/jwks");
    return json;
  }

  static JSONObject load(final String resource) throws IOException, ParseException {
    try (final InputStream in = Objects.requireNonNull(OIDCProviderMetadataTest.class.getResourceAsStream(resource))) {
      return JSONObjectUtils.parse(new String(in.readAllBytes(), StandardCharsets.UTF_8));
    }
  }

}
