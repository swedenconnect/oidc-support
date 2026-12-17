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
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.langtag.LangTag;
import com.nimbusds.oauth2.sdk.GrantType;
import com.nimbusds.oauth2.sdk.ParseException;
import com.nimbusds.oauth2.sdk.ResponseType;
import com.nimbusds.oauth2.sdk.Scope;
import com.nimbusds.oauth2.sdk.auth.ClientAuthenticationMethod;
import com.nimbusds.openid.connect.sdk.SubjectType;
import com.nimbusds.openid.connect.sdk.claims.ACR;
import com.nimbusds.openid.connect.sdk.federation.registration.ClientRegistrationType;
import net.minidev.json.JSONObject;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link OIDCClientMetadataBuilder}.
 *
 * @author Martin Lindström
 */
class OIDCClientMetadataBuilderTest {

  @Test
  @SuppressWarnings("HttpUrlsUsage") // The ACR is an identifier defined with the http scheme, not a link
  void allParameters() throws Exception {
    final ECKey key = new ECKeyGenerator(Curve.P_256).keyID("rp-1").generate();
    final OIDCClientMetadataBuilder builder = new OIDCClientMetadataBuilder()
        .organizationName("Example AB")
        .organizationName("Exempel AB", "sv")
        .organizationIdentifier("urn:glue:iso6523:0007:5560000000")
        .organizationUri(URI.create("https://example.com"))
        .displayName("Example service")
        .displayName("Exempeltjänst", "sv")
        .description("A service")
        .keywords(List.of("example"))
        .contacts(List.of("support@example.com"))
        .logoUri(URI.create("https://example.com/logo.svg"))
        .policyUri(URI.create("https://example.com/policy"))
        .informationUri(URI.create("https://example.com/info"))
        .jwks(new JWKSet(key))
        .redirectUris(List.of(URI.create("https://rp.example.com/cb")))
        .responseTypes(List.of(ResponseType.CODE))
        .grantTypes(List.of(GrantType.AUTHORIZATION_CODE))
        .clientRegistrationTypes(List.of(ClientRegistrationType.AUTOMATIC))
        .clientName("Example RP")
        .clientName("Exempel-RP", "sv")
        .clientUri(URI.create("https://rp.example.com"))
        .clientUri(URI.create("https://rp.example.com/sv"), "sv")
        .tosUri(URI.create("https://rp.example.com/tos"))
        .subjectType(SubjectType.PAIRWISE)
        .sectorIdentifierUri(URI.create("https://rp.example.com/sector.json"))
        .tokenEndpointAuthMethod(ClientAuthenticationMethod.PRIVATE_KEY_JWT)
        .tokenEndpointAuthSigningAlg(JWSAlgorithm.ES256)
        .scope(new Scope("openid", "https://id.oidc.se/scope/naturalPersonNumber"))
        .defaultAcrValues(List.of(new ACR("http://id.elegnamnden.se/loa/1.0/loa3")))
        .defaultMaxAge(3600)
        .requireAuthTime(true)
        .requestUris(List.of(URI.create("https://rp.example.com/req")))
        .initiateLoginUri(URI.create("https://rp.example.com/login"))
        .postLogoutRedirectUris(List.of(URI.create("https://rp.example.com/logout")))
        .idTokenSignedResponseAlg(JWSAlgorithm.RS256)
        .idTokenEncryptedResponseAlg(JWEAlgorithm.RSA_OAEP_256)
        .idTokenEncryptedResponseEnc(EncryptionMethod.A256GCM)
        .userinfoSignedResponseAlg(JWSAlgorithm.RS256)
        .userinfoEncryptedResponseAlg(JWEAlgorithm.ECDH_ES)
        .userinfoEncryptedResponseEnc(EncryptionMethod.A128GCM)
        .requestObjectSigningAlg(JWSAlgorithm.ES256)
        .requestObjectEncryptionAlg(JWEAlgorithm.RSA_OAEP_256)
        .requestObjectEncryptionEnc(EncryptionMethod.A256GCM)
        .subjectTypesSupported(List.of(SubjectType.PAIRWISE, SubjectType.PUBLIC))
        .idTokenSigningAlgValuesSupported(List.of(JWSAlgorithm.RS256, JWSAlgorithm.ES256))
        .idTokenEncryptionAlgValuesSupported(List.of(JWEAlgorithm.RSA_OAEP_256, JWEAlgorithm.ECDH_ES))
        .idTokenEncryptionEncValuesSupported(List.of(EncryptionMethod.A256GCM, EncryptionMethod.A128GCM))
        .userinfoSigningAlgValuesSupported(List.of(JWSAlgorithm.RS256))
        .userinfoEncryptionAlgValuesSupported(List.of(JWEAlgorithm.ECDH_ES))
        .userinfoEncryptionEncValuesSupported(List.of(EncryptionMethod.A128GCM))
        .requestObjectSigningAlgValuesSupported(List.of(JWSAlgorithm.ES256, JWSAlgorithm.RS256))
        .requestObjectEncryptionAlgValuesSupported(List.of(JWEAlgorithm.RSA_OAEP_256))
        .requestObjectEncryptionEncValuesSupported(List.of(EncryptionMethod.A256GCM))
        .tokenEndpointAuthMethodsSupported(
            List.of(ClientAuthenticationMethod.PRIVATE_KEY_JWT, ClientAuthenticationMethod.CLIENT_SECRET_BASIC))
        .tokenEndpointAuthSigningAlgValuesSupported(List.of(JWSAlgorithm.ES256));

    final Map<String, Object> map = builder.toMap();
    assertThat(map)
        .containsEntry("organization_name#sv", "Exempel AB")
        .containsEntry("display_name#sv", "Exempeltjänst")
        .containsEntry("client_name#sv", "Exempel-RP")
        .containsEntry("client_uri#sv", "https://rp.example.com/sv")
        .containsEntry("redirect_uris", List.of("https://rp.example.com/cb"))
        .containsEntry("response_types", List.of("code"))
        .containsEntry("grant_types", List.of("authorization_code"))
        .containsEntry("client_registration_types", List.of("automatic"))
        .containsEntry("subject_type", "pairwise")
        .containsEntry("token_endpoint_auth_method", "private_key_jwt")
        .containsEntry("scope", "openid https://id.oidc.se/scope/naturalPersonNumber")
        .containsEntry("default_max_age", 3600)
        .containsEntry("require_auth_time", true)
        .containsEntry("id_token_encrypted_response_alg", "RSA-OAEP-256")
        .containsEntry("subject_types_supported", List.of("pairwise", "public"))
        .containsEntry("id_token_signing_alg_values_supported", List.of("RS256", "ES256"))
        .containsEntry("id_token_encryption_alg_values_supported", List.of("RSA-OAEP-256", "ECDH-ES"))
        .containsEntry("id_token_encryption_enc_values_supported", List.of("A256GCM", "A128GCM"))
        .containsEntry("userinfo_encryption_alg_values_supported", List.of("ECDH-ES"))
        .containsEntry("userinfo_encryption_enc_values_supported", List.of("A128GCM"))
        .containsEntry("request_object_signing_alg_values_supported", List.of("ES256", "RS256"))
        .containsEntry("request_object_encryption_alg_values_supported", List.of("RSA-OAEP-256"))
        .containsEntry("request_object_encryption_enc_values_supported", List.of("A256GCM"))
        .containsEntry("token_endpoint_auth_methods_supported", List.of("private_key_jwt", "client_secret_basic"))
        .containsEntry("token_endpoint_auth_signing_alg_values_supported", List.of("ES256"));
    assertThat(map.get("jwks").toString()).doesNotContain("\"d\"");
    assertThat(map).hasSize(54);

    final OIDCClientMetadata metadata = builder.build();
    assertThat(metadata.getRedirectionURIs()).containsExactly(URI.create("https://rp.example.com/cb"));
    assertThat(metadata.getName()).isEqualTo("Example RP");
    assertThat(metadata.getName(LangTag.parse("sv"))).isEqualTo("Exempel-RP");
    assertThat(metadata.getSubjectType()).isEqualTo(SubjectType.PAIRWISE);
    assertThat(metadata.getTokenEndpointAuthMethod()).isEqualTo(ClientAuthenticationMethod.PRIVATE_KEY_JWT);
    assertThat(metadata.getIDTokenJWEAlg()).isEqualTo(JWEAlgorithm.RSA_OAEP_256);
    assertThat(metadata.getJWKSet().getKeyByKeyId("rp-1")).isNotNull();
    assertThat(metadata.getCustomField("organization_identifier")).isEqualTo("urn:glue:iso6523:0007:5560000000");
    assertThat(metadata.getCustomField("display_name#sv")).isEqualTo("Exempeltjänst");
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

    // Round trip through the Nimbus parse method
    final JSONObject json = OIDCClientMetadata.parse(new JSONObject(map)).toJSONObject();
    assertThat(json).containsAllEntriesOf(map);
  }

  @Test
  void nullRemovesParameter() {
    final OIDCClientMetadataBuilder builder = new OIDCClientMetadataBuilder()
        .clientName("Example")
        .clientName("Exempel", "sv")
        .parameter("custom", "value");
    builder.clientName(null).clientName(null, "sv").parameter("custom", null);
    assertThat(builder.toMap()).isEmpty();
  }

  @Test
  void languageTags() throws Exception {
    final OIDCClientMetadataBuilder builder = new OIDCClientMetadataBuilder()
        .clientName("Exempel", LangTag.parse("sv-SE"))
        .clientUri(URI.create("https://rp.example.com/en"), "EN")
        .organizationName("Exempel AB", "SV-se")
        .displayName("Example", new LangTag("en"))
        .description("Ett exempel", "sv")
        .parameter("custom", (String) null, "no language")
        .parameter("custom", "sv", "svenska");
    assertThat(builder.toMap())
        .containsEntry("client_name#sv-SE", "Exempel")
        .containsEntry("client_uri#en", "https://rp.example.com/en")
        .containsEntry("organization_name#sv-SE", "Exempel AB")
        .containsEntry("display_name#en", "Example")
        .containsEntry("description#sv", "Ett exempel")
        .containsEntry("custom", "no language")
        .containsEntry("custom#sv", "svenska");
  }

  @Test
  void invalidLanguageTagFails() {
    final OIDCClientMetadataBuilder builder = new OIDCClientMetadataBuilder();
    assertThatThrownBy(() -> builder.clientName("Example", "not a tag!"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("Invalid language tag: 'not a tag!'");
    assertThatThrownBy(() -> builder.clientUri(URI.create("https://rp.example.com"), ""))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> builder.displayName("Example", "not a tag!"))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> builder.parameter("custom", "not a tag!", "value"))
        .isInstanceOf(IllegalArgumentException.class);
    assertThat(builder.toMap()).isEmpty();
  }

  @Test
  void toMapGivesCopy() {
    final OIDCClientMetadataBuilder builder = new OIDCClientMetadataBuilder()
        .contacts(List.of("a@example.com"));
    @SuppressWarnings("unchecked") final List<Object> contacts = (List<Object>) builder.toMap().get("contacts");
    contacts.add("b@example.com");
    assertThat(builder.toMap().get("contacts")).isEqualTo(List.of("a@example.com"));
  }

  @Test
  void toMapGivesDeepCopy() {
    final OIDCClientMetadataBuilder builder = new OIDCClientMetadataBuilder()
        .parameter("custom", new LinkedHashMap<>(Map.of("values", new ArrayList<>(List.of("a")))));
    @SuppressWarnings("unchecked")
    final Map<String, Object> custom = (Map<String, Object>) builder.toMap().get("custom");
    custom.put("other", "b");
    assertThat(builder.toMap().get("custom")).isEqualTo(Map.of("values", List.of("a")));
  }

  @Test
  void copyConstructorGivesIndependentCopy() throws Exception {
    final OIDCClientMetadataBuilder builder = new OIDCClientMetadataBuilder()
        .clientName("Example")
        .redirectUris(List.of(URI.create("https://rp.example.com/cb")))
        .jwks(new JWKSet(new ECKeyGenerator(Curve.P_256).keyID("rp-1").generate()));

    final OIDCClientMetadataBuilder copy = new OIDCClientMetadataBuilder(builder);
    assertThat(copy.toMap()).isEqualTo(builder.toMap());
    assertThat(copy.build().getName()).isEqualTo("Example");

    copy.clientName("Copy").contacts(List.of("a@example.com"));
    builder.clientName(null);
    assertThat(builder.toMap()).doesNotContainKeys("client_name", "contacts");
    assertThat(copy.toMap()).containsEntry("client_name", "Copy").containsKey("contacts");
  }

  @Test
  void mapConstructorCopiesTheMetadata() {
    final List<Object> uris = new ArrayList<>(List.of("https://rp.example.com/cb"));
    final Map<String, Object> custom = new LinkedHashMap<>(Map.of("values", new ArrayList<>(List.of("a"))));
    final Map<String, Object> metadata = new LinkedHashMap<>();
    metadata.put("redirect_uris", uris);
    metadata.put("custom", custom);
    metadata.put("client_name", null);

    final OIDCClientMetadataBuilder builder = new OIDCClientMetadataBuilder(metadata);
    assertThat(builder.toMap())
        .containsOnlyKeys("redirect_uris", "custom")
        .containsEntry("redirect_uris", List.of("https://rp.example.com/cb"));

    uris.add("https://rp.example.com/other");
    custom.put("other", "b");
    assertThat(builder.toMap())
        .containsEntry("redirect_uris", List.of("https://rp.example.com/cb"))
        .containsEntry("custom", Map.of("values", List.of("a")));
    assertThat(builder.build().getRedirectionURIs()).containsExactly(URI.create("https://rp.example.com/cb"));
  }

  @Test
  void mapConstructorAcceptsNimbusJson() {
    final OIDCClientMetadata metadata = new OIDCClientMetadataBuilder()
        .redirectUris(List.of(URI.create("https://rp.example.com/cb")))
        .clientName("Example")
        .build();
    final OIDCClientMetadataBuilder builder = new OIDCClientMetadataBuilder(metadata.toJSONObject());
    assertThat(builder.build().getName()).isEqualTo("Example");
  }

  @Test
  void invalidMetadataFails() {
    assertThatThrownBy(() -> new OIDCClientMetadataBuilder().parameter("redirect_uris", "not a list").build())
        .isInstanceOf(MetadataException.class)
        .hasMessageStartingWith("Invalid Relying Party metadata: ")
        .hasCauseInstanceOf(ParseException.class);
  }

}
