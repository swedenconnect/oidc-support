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
package se.swedenconnect.oidc.op.userinfo;

import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.RSADecrypter;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.EncryptedJWT;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.id.Subject;
import com.nimbusds.openid.connect.sdk.UserInfoSuccessResponse;
import com.nimbusds.openid.connect.sdk.claims.UserInfo;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientMetadata;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidc.keys.KeySelectionException;
import se.swedenconnect.security.credential.BasicCredential;
import se.swedenconnect.security.credential.PkiCredential;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link UserInfoResponseBuilder}.
 *
 * @author Martin Lindström
 */
class UserInfoResponseBuilderTest {

  private static final String ISSUER = "https://op.example.com";

  private static final String CLIENT_ID = "rp-client";

  private static KeyPair rsa;

  private static RSAKey clientKey;

  @BeforeAll
  static void init() throws Exception {
    final KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
    generator.initialize(2048);
    rsa = generator.generateKeyPair();
    final KeyPair client = generator.generateKeyPair();
    clientKey = new RSAKey.Builder((RSAPublicKey) client.getPublic())
        .privateKey(client.getPrivate())
        .keyID("rp-enc")
        .keyUse(KeyUse.ENCRYPTION)
        .build();
  }

  @Test
  void plainWhenNothingIsRegistered() throws Exception {
    final UserInfoSuccessResponse response = new UserInfoResponseBuilder().userInfo(userInfo()).build();
    assertThat(response.getUserInfo().getSubject().getValue()).isEqualTo("user");
    assertThat(response.getUserInfoJWT()).isNull();

    final UserInfoSuccessResponse withMetadata = new UserInfoResponseBuilder()
        .userInfo(userInfo())
        .clientMetadata(new OIDCClientMetadata())
        .build();
    assertThat(withMetadata.getUserInfoJWT()).isNull();
  }

  @Test
  void signed() throws Exception {
    final OIDCClientMetadata metadata = new OIDCClientMetadata();
    metadata.setUserInfoJWSAlg(JWSAlgorithm.PS256);
    final UserInfoSuccessResponse response = this.builder().clientMetadata(metadata).build();
    final SignedJWT jwt = (SignedJWT) response.getUserInfoJWT();
    assertThat(jwt.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.PS256);
    assertThat(jwt.verify(new RSASSAVerifier((RSAPublicKey) rsa.getPublic()))).isTrue();
    final JWTClaimsSet claims = jwt.getJWTClaimsSet();
    assertThat(claims.getIssuer()).isEqualTo(ISSUER);
    assertThat(claims.getAudience()).containsExactly(CLIENT_ID);
    assertThat(claims.getSubject()).isEqualTo("user");
    assertThat(claims.getStringClaim("name")).isEqualTo("Kalle Anka");
  }

  @Test
  void encryptedOnly() throws Exception {
    final OIDCClientMetadata metadata = new OIDCClientMetadata();
    metadata.setUserInfoJWEAlg(JWEAlgorithm.RSA_OAEP_256);
    metadata.setUserInfoJWEEnc(EncryptionMethod.A256GCM);
    final UserInfoSuccessResponse response = this.builder()
        .clientMetadata(metadata)
        .clientKeys(new JWKSet(clientKey.toPublicJWK()))
        .build();
    final EncryptedJWT jwt = (EncryptedJWT) response.getUserInfoJWT();
    assertThat(jwt.getHeader().getEncryptionMethod()).isEqualTo(EncryptionMethod.A256GCM);
    assertThat(jwt.getHeader().getContentType()).isNull();
    jwt.decrypt(new RSADecrypter(clientKey));
    assertThat(jwt.getJWTClaimsSet().getSubject()).isEqualTo("user");
    assertThat(jwt.getJWTClaimsSet().getIssuer()).isEqualTo(ISSUER);
  }

  @Test
  void signedAndEncrypted() throws Exception {
    final OIDCClientMetadata metadata = new OIDCClientMetadata();
    metadata.setUserInfoJWSAlg(JWSAlgorithm.RS256);
    metadata.setUserInfoJWEAlg(JWEAlgorithm.RSA_OAEP_256);
    final UserInfoSuccessResponse response = this.builder()
        .clientMetadata(metadata)
        .clientKeys(new JWKSet(clientKey.toPublicJWK()))
        .build();
    final EncryptedJWT jwt = (EncryptedJWT) response.getUserInfoJWT();
    assertThat(jwt.getHeader().getEncryptionMethod()).isEqualTo(EncryptionMethod.A128CBC_HS256);
    assertThat(jwt.getHeader().getContentType()).isEqualTo("JWT");
    jwt.decrypt(new RSADecrypter(clientKey));
    final SignedJWT inner = jwt.getPayload().toSignedJWT();
    assertThat(inner.verify(new RSASSAVerifier((RSAPublicKey) rsa.getPublic()))).isTrue();
    assertThat(inner.getJWTClaimsSet().getStringClaim("name")).isEqualTo("Kalle Anka");
  }

  @Test
  void missingSettings() {
    final OIDCClientMetadata metadata = new OIDCClientMetadata();
    metadata.setUserInfoJWSAlg(JWSAlgorithm.RS256);
    assertThatThrownBy(() -> new UserInfoResponseBuilder().build())
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("userInfo");
    assertThatThrownBy(() -> new UserInfoResponseBuilder().userInfo(userInfo()).clientMetadata(metadata).build())
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("No keys");
    assertThatThrownBy(() -> this.builder().issuer(null).clientMetadata(metadata).build())
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("issuer");

    final OIDCClientMetadata encryption = new OIDCClientMetadata();
    encryption.setUserInfoJWEAlg(JWEAlgorithm.RSA_OAEP_256);
    assertThatThrownBy(() -> this.builder().clientMetadata(encryption).build())
        .isInstanceOf(KeySelectionException.class)
        .hasMessageContaining("no keys of the peer were given");
  }

  @Test
  void theUserInfoIsNotChanged() throws Exception {
    final OIDCClientMetadata metadata = new OIDCClientMetadata();
    metadata.setUserInfoJWSAlg(JWSAlgorithm.RS256);
    final UserInfo userInfo = userInfo();
    this.builder().userInfo(userInfo).clientMetadata(metadata).build();
    assertThat(userInfo.getIssuer()).isNull();
    assertThat(userInfo.getAudience()).isNull();
  }

  @Test
  void copiesTheSettings() throws Exception {
    final OIDCClientMetadata metadata = new OIDCClientMetadata();
    metadata.setUserInfoJWSAlg(JWSAlgorithm.RS256);
    final UserInfoResponseBuilder template = this.builder().clientMetadata(metadata);
    final UserInfo other = new UserInfo(new Subject("other"));
    final SignedJWT jwt = (SignedJWT) UserInfoResponseBuilder.from(template).userInfo(other).build()
        .getUserInfoJWT();
    assertThat(jwt.getJWTClaimsSet().getSubject()).isEqualTo("other");
    assertThat(jwt.getHeader().getKeyID()).isEqualTo("op-rsa");
    assertThat(template.build().getUserInfoJWT().getJWTClaimsSet().getSubject()).isEqualTo("user");
  }

  private UserInfoResponseBuilder builder() {
    final PkiCredential credential = new BasicCredential(rsa);
    credential.getMetadata().setKeyId("op-rsa");
    return new UserInfoResponseBuilder()
        .credential(credential)
        .issuer(ISSUER)
        .clientId(CLIENT_ID)
        .userInfo(userInfo());
  }

  private static UserInfo userInfo() {
    final UserInfo userInfo = new UserInfo(new Subject("user"));
    userInfo.setName("Kalle Anka");
    return userInfo;
  }

}
