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
package se.swedenconnect.oidc.op.idtoken;

import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.DirectDecrypter;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jose.crypto.RSADecrypter;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.EncryptedJWT;
import com.nimbusds.jwt.JWT;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.auth.Secret;
import com.nimbusds.oauth2.sdk.token.BearerAccessToken;
import com.nimbusds.openid.connect.sdk.Nonce;
import com.nimbusds.openid.connect.sdk.claims.AccessTokenHash;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientMetadata;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import se.swedenconnect.oidc.core.ClockSettings;
import se.swedenconnect.oidc.keys.ApplicationKeys;
import se.swedenconnect.oidc.keys.KeySelectionException;
import se.swedenconnect.oidc.keys.SymmetricKey;
import se.swedenconnect.security.credential.BasicCredential;
import se.swedenconnect.security.credential.PkiCredential;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link IdTokenBuilder}.
 *
 * @author Martin Lindström
 */
class IdTokenBuilderTest {

  private static final String ISSUER = "https://op.example.com";

  private static final String CLIENT_ID = "rp-client";

  private static final String SECRET = "0123456789abcdef0123456789abcdef";

  private static final Instant NOW = Instant.parse("2026-12-18T10:00:00Z");

  private static KeyPair rsa;

  private static KeyPair ec;

  private static RSAKey clientKey;

  @BeforeAll
  static void init() throws Exception {
    final KeyPairGenerator rsaGenerator = KeyPairGenerator.getInstance("RSA");
    rsaGenerator.initialize(2048);
    rsa = rsaGenerator.generateKeyPair();
    final KeyPairGenerator ecGenerator = KeyPairGenerator.getInstance("EC");
    ecGenerator.initialize(new ECGenParameterSpec("secp384r1"));
    ec = ecGenerator.generateKeyPair();
    final KeyPair client = rsaGenerator.generateKeyPair();
    clientKey = new RSAKey.Builder((RSAPublicKey) client.getPublic())
        .privateKey(client.getPrivate())
        .keyID("rp-enc")
        .keyUse(KeyUse.ENCRYPTION)
        .build();
  }

  @Test
  void requiredClaimsAndDefaultAlgorithm() throws Exception {
    final JWT jwt = this.builder().build();
    final SignedJWT signed = (SignedJWT) jwt;
    assertThat(signed.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.RS256);
    assertThat(signed.getHeader().getKeyID()).isEqualTo("op-rsa");
    assertThat(signed.verify(new RSASSAVerifier((RSAPublicKey) rsa.getPublic()))).isTrue();
    final JWTClaimsSet claims = signed.getJWTClaimsSet();
    assertThat(claims.getIssuer()).isEqualTo(ISSUER);
    assertThat(claims.getSubject()).isEqualTo("user");
    assertThat(claims.getAudience()).containsExactly(CLIENT_ID);
    assertThat(claims.getIssueTime()).isEqualTo(Date.from(NOW));
    assertThat(claims.getExpirationTime()).isEqualTo(Date.from(NOW.plus(IdTokenBuilder.DEFAULT_LIFETIME)));
    assertThat(claims.getClaims()).containsOnlyKeys("iss", "sub", "aud", "iat", "exp");
  }

  @Test
  void optionalClaims() throws Exception {
    final Instant authTime = NOW.minusSeconds(30);
    final JWTClaimsSet claims = this.builder()
        .nonce(new Nonce("n-1"))
        .authTime(authTime)
        .acr("urn:example:acr:loa3")
        .amr(List.of("pwd", "otp"))
        .sessionId("s-1")
        .lifetime(Duration.ofMinutes(1))
        .claim("name", "Kalle Anka")
        .claim("address", Map.of("country", "SE"))
        .build().getJWTClaimsSet();
    assertThat(claims.getStringClaim("nonce")).isEqualTo("n-1");
    assertThat(claims.getDateClaim("auth_time")).isEqualTo(Date.from(authTime));
    assertThat(claims.getStringClaim("acr")).isEqualTo("urn:example:acr:loa3");
    assertThat(claims.getStringListClaim("amr")).containsExactly("pwd", "otp");
    assertThat(claims.getStringClaim("sid")).isEqualTo("s-1");
    assertThat(claims.getStringClaim("name")).isEqualTo("Kalle Anka");
    assertThat(claims.getJSONObjectClaim("address")).containsEntry("country", "SE");
    assertThat(claims.getExpirationTime()).isEqualTo(Date.from(NOW.plusSeconds(60)));

    assertThat(this.builder().amr("pwd", "otp").build().getJWTClaimsSet().getStringListClaim("amr"))
        .containsExactly("pwd", "otp");
    assertThat(this.builder().amr("pwd").amr((String[]) null).build().getJWTClaimsSet().getClaim("amr")).isNull();
  }

  @Test
  void accessTokenHashFollowsTheSigningAlgorithm() throws Exception {
    final BearerAccessToken accessToken = new BearerAccessToken("access-token");
    final PkiCredential ecCredential = credential(ec, "op-ec");
    final OIDCClientMetadata metadata = new OIDCClientMetadata();
    metadata.setIDTokenJWSAlg(JWSAlgorithm.ES384);
    final SignedJWT jwt = (SignedJWT) this.builder()
        .credential(ecCredential)
        .clientMetadata(metadata)
        .accessToken(accessToken)
        .build();
    assertThat(jwt.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.ES384);
    assertThat(jwt.verify(new ECDSAVerifier((ECPublicKey) ec.getPublic()))).isTrue();
    assertThat(jwt.getJWTClaimsSet().getStringClaim("at_hash"))
        .isEqualTo(AccessTokenHash.compute(accessToken, JWSAlgorithm.ES384, null).getValue())
        .isNotEqualTo(AccessTokenHash.compute(accessToken, JWSAlgorithm.RS256, null).getValue());
  }

  @Test
  void registeredAlgorithmIsBinding() {
    final OIDCClientMetadata metadata = new OIDCClientMetadata();
    metadata.setIDTokenJWSAlg(JWSAlgorithm.ES256);
    assertThatThrownBy(() -> this.builder().clientMetadata(metadata).build())
        .isInstanceOf(KeySelectionException.class)
        .hasMessageContaining("ES256");
  }

  @Test
  void signsWithTheClientSecret() throws Exception {
    final OIDCClientMetadata metadata = new OIDCClientMetadata();
    metadata.setIDTokenJWSAlg(JWSAlgorithm.HS256);
    final SignedJWT jwt = (SignedJWT) this.builder()
        .symmetricKeyResolver((applicationId, peerId) -> ISSUER.equals(applicationId) && CLIENT_ID.equals(peerId)
            ? new SymmetricKey(new Secret(SECRET))
            : null)
        .clientMetadata(metadata)
        .build();
    assertThat(jwt.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.HS256);
    assertThat(jwt.verify(new MACVerifier(SECRET))).isTrue();
  }

  @Test
  void encryptsToTheClientsKey() throws Exception {
    final OIDCClientMetadata metadata = new OIDCClientMetadata();
    metadata.setIDTokenJWEAlg(JWEAlgorithm.RSA_OAEP_256);
    final JWT jwt = this.builder()
        .clientMetadata(metadata)
        .clientKeys(new JWKSet(clientKey.toPublicJWK()))
        .build();
    final EncryptedJWT encrypted = (EncryptedJWT) jwt;
    assertThat(encrypted.getHeader().getAlgorithm()).isEqualTo(JWEAlgorithm.RSA_OAEP_256);
    assertThat(encrypted.getHeader().getEncryptionMethod()).isEqualTo(EncryptionMethod.A128CBC_HS256);
    assertThat(encrypted.getHeader().getContentType()).isEqualTo("JWT");
    assertThat(encrypted.getHeader().getKeyID()).isEqualTo("rp-enc");
    encrypted.decrypt(new RSADecrypter(clientKey));
    final SignedJWT inner = encrypted.getPayload().toSignedJWT();
    assertThat(inner.verify(new RSASSAVerifier((RSAPublicKey) rsa.getPublic()))).isTrue();
    assertThat(inner.getJWTClaimsSet().getSubject()).isEqualTo("user");

    metadata.setIDTokenJWEEnc(EncryptionMethod.A256GCM);
    assertThat(((EncryptedJWT) this.builder().clientMetadata(metadata).clientKeys(new JWKSet(clientKey)).build())
        .getHeader().getEncryptionMethod()).isEqualTo(EncryptionMethod.A256GCM);
  }

  @Test
  void encryptionNeedsTheClientsKeys() throws Exception {
    final OIDCClientMetadata metadata = new OIDCClientMetadata();
    metadata.setIDTokenJWEAlg(JWEAlgorithm.RSA_OAEP_256);
    assertThatThrownBy(() -> this.builder().clientMetadata(metadata).build())
        .isInstanceOf(KeySelectionException.class)
        .hasMessageContaining("no keys of the peer were given");

    // dir uses the client secret, so no keys of the client are needed
    metadata.setIDTokenJWEAlg(JWEAlgorithm.DIR);
    final EncryptedJWT jwt = (EncryptedJWT) this.builder()
        .symmetricKeyResolver((applicationId, peerId) -> new SymmetricKey(new Secret(SECRET)))
        .clientMetadata(metadata)
        .build();
    final byte[] key = Arrays.copyOf(MessageDigest.getInstance("SHA-256").digest(SECRET.getBytes()), 32);
    jwt.decrypt(new DirectDecrypter(key));
    assertThat(jwt.getPayload().toSignedJWT().getJWTClaimsSet().getSubject()).isEqualTo("user");
  }

  @Test
  void missingSettings() {
    assertThatThrownBy(() -> new IdTokenBuilder().issuer(ISSUER).clientId(CLIENT_ID).subject("user").build())
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("No keys");
    assertThatThrownBy(() -> this.builder().issuer(null).build())
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("issuer");
    assertThatThrownBy(() -> this.builder().clientId(null).build())
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("clientId");
    assertThatThrownBy(() -> this.builder().subject(null).build())
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("subject");
    assertThatThrownBy(() -> this.builder()
        .applicationKeys(new ApplicationKeys(credential(rsa, "x"), null, null, null))
        .build())
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("cannot be given together");
  }

  @Test
  void invalidSettings() {
    assertThatThrownBy(() -> new IdTokenBuilder().claim("nonce", "n"))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new IdTokenBuilder().claim("when", Instant.EPOCH))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new IdTokenBuilder().claim("nested", Map.of("when", Instant.EPOCH)))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new IdTokenBuilder().claim("list", List.of(new Object())))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new IdTokenBuilder().lifetime(Duration.ZERO))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void applicationKeysCanBeGiven() throws Exception {
    final JWT jwt = new IdTokenBuilder()
        .applicationKeys(new ApplicationKeys(credential(rsa, "keys"), null, null, null))
        .issuer(ISSUER)
        .clientId(CLIENT_ID)
        .subject("user")
        .build();
    assertThat(((SignedJWT) jwt).getHeader().getKeyID()).isEqualTo("keys");
  }

  @Test
  void copiesTheSettings() throws Exception {
    final IdTokenBuilder template = this.builder().claim("name", "Kalle");
    final IdTokenBuilder copy = IdTokenBuilder.from(template).subject("other").claim("name", null);
    assertThat(copy.build().getJWTClaimsSet().getSubject()).isEqualTo("other");
    assertThat(copy.build().getJWTClaimsSet().getClaim("name")).isNull();
    final JWTClaimsSet original = template.build().getJWTClaimsSet();
    assertThat(original.getSubject()).isEqualTo("user");
    assertThat(original.getStringClaim("name")).isEqualTo("Kalle");
    assertThat(((SignedJWT) template.build()).getHeader().getKeyID()).isEqualTo("op-rsa");
  }

  private IdTokenBuilder builder() {
    return new IdTokenBuilder()
        .credential(credential(rsa, "op-rsa"))
        .issuer(ISSUER)
        .clientId(CLIENT_ID)
        .subject("user")
        .clockSettings(new ClockSettings(Clock.fixed(NOW, ZoneOffset.UTC), ClockSettings.DEFAULT_CLOCK_SKEW));
  }

  private static PkiCredential credential(final KeyPair keyPair, final String keyId) {
    final PkiCredential credential = new BasicCredential(keyPair);
    credential.getMetadata().setKeyId(keyId);
    return credential;
  }

}
