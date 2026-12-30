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
package se.swedenconnect.oidc.keys;

import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.JWEObject;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.ECDHEncrypter;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jose.crypto.RSAEncrypter;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyOperation;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.EncryptedJWT;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.auth.Secret;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import se.swedenconnect.security.credential.BasicCredential;
import se.swedenconnect.security.credential.PkiCredential;
import se.swedenconnect.security.credential.PkiCredentialCollection;

import javax.crypto.spec.SecretKeySpec;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link ApplicationKeys} and the default selectors.
 *
 * @author Martin Lindström
 */
class ApplicationKeysTest {

  private static final String SECRET = "0123456789abcdef0123456789abcdef";

  private static final String OP = "https://op.example.com";

  private static final String CLIENT_ID = "rp-client";

  private static final JWTClaimsSet CLAIMS = new JWTClaimsSet.Builder().issuer("https://op.example.com").build();

  private static KeyPair rsa1;

  private static KeyPair rsa2;

  private static KeyPair ec256;

  private static KeyPair ec384;

  @BeforeAll
  static void generateKeys() throws Exception {
    final KeyPairGenerator rsaGenerator = KeyPairGenerator.getInstance("RSA");
    rsaGenerator.initialize(2048);
    rsa1 = rsaGenerator.generateKeyPair();
    rsa2 = rsaGenerator.generateKeyPair();
    final KeyPairGenerator ecGenerator = KeyPairGenerator.getInstance("EC");
    ecGenerator.initialize(new ECGenParameterSpec("secp256r1"));
    ec256 = ecGenerator.generateKeyPair();
    ecGenerator.initialize(new ECGenParameterSpec("secp384r1"));
    ec384 = ecGenerator.generateKeyPair();
  }

  // Signing

  @Test
  void bindingRegisteredAlgorithmIsUsed() throws Exception {
    final ApplicationKeys keys = keys(credential(rsa1, "rsa", null), credential(ec256, "ec", null));
    final SignedJWT jwt = keys.sign(CLAIMS, JOSEObjectType.JWT,
        new SigningRequirements("id_token", JWSAlgorithm.PS256, true, List.of(JWSAlgorithm.ES256), null, null, null,
            null));
    assertThat(jwt.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.PS256);
    assertThat(jwt.getHeader().getKeyID()).isEqualTo("rsa");
    assertThat(jwt.getHeader().getType()).isEqualTo(JOSEObjectType.JWT);
    assertThat(jwt.verify(new RSASSAVerifier((RSAPublicKey) rsa1.getPublic()))).isTrue();
  }

  @Test
  void bindingRegisteredAlgorithmWithoutKeyFails() {
    final ApplicationKeys keys = keys(credential(ec256, "ec", null));
    assertThatThrownBy(() -> keys.sign(CLAIMS, null,
        new SigningRequirements("id_token", JWSAlgorithm.RS256, true, null, null, null, null, null)))
        .isInstanceOf(KeySelectionException.class)
        .hasMessageContaining("id_token")
        .hasMessageContaining("RS256")
        .hasMessageContaining("registered");
    assertThatThrownBy(() -> keys.sign(CLAIMS, null,
        new SigningRequirements("id_token", JWSAlgorithm.EdDSA, true, null, null, null, null, null)))
        .isInstanceOf(KeySelectionException.class)
        .hasMessageContaining("not supported");
  }

  @Test
  void defaultOfSpecificationIsUsedWhenNothingIsRegistered() throws Exception {
    final ApplicationKeys keys = keys(credential(ec256, "ec", null), credential(rsa1, "rsa", null));
    final SignedJWT jwt = keys.sign(CLAIMS, null,
        new SigningRequirements("id_token", null, false, List.of(JWSAlgorithm.ES256), JWSAlgorithm.RS256, null, null,
            null));
    assertThat(jwt.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.RS256);
  }

  @Test
  void defaultOfSpecificationWithoutKeyFails() {
    final ApplicationKeys keys = keys(credential(ec256, "ec", null));
    assertThatThrownBy(() -> keys.sign(CLAIMS, null,
        new SigningRequirements("id_token", null, false, null, JWSAlgorithm.RS256, null, null, null)))
        .isInstanceOf(KeySelectionException.class)
        .hasMessageContaining("default");
  }

  @Test
  void applicationOrderDecidesAmongPeerAlgorithms() throws Exception {
    final PkiCredential rsa = credential(rsa1, "rsa", null);
    final PkiCredential ec = credential(ec256, "ec", null);
    final SigningRequirements requirements = new SigningRequirements("request_object", null, false,
        List.of(JWSAlgorithm.RS256, JWSAlgorithm.ES256), null, null, null, null);

    // The default order puts ES256 before RS256, whatever the order of the peer's list
    assertThat(keys(rsa, ec).sign(CLAIMS, null, requirements).getHeader().getAlgorithm())
        .isEqualTo(JWSAlgorithm.ES256);

    // The application's own order
    final ApplicationKeys own = new ApplicationKeys(new PkiCredentialCollection(List.of(rsa, ec)), null,
        new OrderedSigningAlgorithmSelector(List.of(JWSAlgorithm.PS256, JWSAlgorithm.RS256)), null);
    assertThat(own.sign(CLAIMS, null, requirements).getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.RS256);
  }

  @Test
  void withoutPeerListTheKeyTypeDecides() throws Exception {
    final SigningRequirements requirements =
        new SigningRequirements("request_object", null, false, null, null, null, null, null);
    assertThat(keys(credential(rsa1, "rsa", null)).sign(CLAIMS, null, requirements).getHeader().getAlgorithm())
        .isEqualTo(JWSAlgorithm.RS256);
    final SignedJWT jwt = keys(credential(ec384, "ec", null)).sign(CLAIMS, null, requirements);
    assertThat(jwt.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.ES384);
    assertThat(jwt.verify(new ECDSAVerifier((ECPublicKey) ec384.getPublic()))).isTrue();
  }

  @Test
  void credentialsSupportRulesDecideAmongCredentials() throws Exception {
    final PkiCredential unspecified = credential(rsa1, "unspecified", null);
    final PkiCredential older = credential(rsa2, "older", PkiCredential.Metadata.USAGE_SIGNING);
    older.getMetadata().setActiveFrom(Instant.now().minusSeconds(3600));
    final PkiCredential newer = credential(rsa2, "newer", PkiCredential.Metadata.USAGE_SIGNING);
    newer.getMetadata().setActiveFrom(Instant.now().minusSeconds(60));
    final SigningRequirements requirements =
        new SigningRequirements("id_token", null, false, List.of(JWSAlgorithm.RS256), null, null, null, null);

    assertThat(keys(unspecified, older, newer).sign(CLAIMS, null, requirements).getHeader().getKeyID())
        .isEqualTo("newer");

    final List<String> seen = new ArrayList<>();
    new ApplicationKeys(new PkiCredentialCollection(List.of(unspecified, older, newer)), null, (candidates, r) -> {
      candidates.forEach(c -> seen.add(Objects.requireNonNull(c.credential()).getMetadata().getKeyId()));
      return candidates.getFirst();
    }, null).sign(CLAIMS, null, requirements);
    assertThat(seen).containsExactly("newer", "older");

    // Without a credential for signing, the credentials without a usage are used
    assertThat(keys(unspecified, credential(rsa2, "enc", PkiCredential.Metadata.USAGE_ENCRYPTION))
        .sign(CLAIMS, null, requirements).getHeader().getKeyID()).isEqualTo("unspecified");
  }

  @Test
  void signingCredentialIsPreferredOverEarlierAlgorithm() throws Exception {
    // ES256 comes before RS256 in the default order, but the EC credential has no usage
    final ApplicationKeys keys = keys(credential(ec256, "ec", null),
        credential(rsa1, "rsa", PkiCredential.Metadata.USAGE_SIGNING));
    final SignedJWT jwt = keys.sign(CLAIMS, null, SigningRequirements.builder("request_object")
        .supportedAlgorithms(List.of(JWSAlgorithm.ES256, JWSAlgorithm.RS256))
        .build());
    assertThat(jwt.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.RS256);
    assertThat(jwt.getHeader().getKeyID()).isEqualTo("rsa");

    // The registered algorithm that is not binding is still tried first
    assertThat(keys.sign(CLAIMS, null, SigningRequirements.builder("request_object")
        .registeredAlgorithm(JWSAlgorithm.ES256)
        .supportedAlgorithms(List.of(JWSAlgorithm.ES256, JWSAlgorithm.RS256))
        .build()).getHeader().getKeyID()).isEqualTo("ec");
  }

  @Test
  void encryptionCredentialIsNotUsedForSigning() {
    final ApplicationKeys keys = keys(credential(rsa1, "enc", PkiCredential.Metadata.USAGE_ENCRYPTION));
    assertThatThrownBy(() -> keys.sign(CLAIMS, null,
        new SigningRequirements("id_token", JWSAlgorithm.RS256, true, null, null, null, null, null)))
        .isInstanceOf(KeySelectionException.class);
  }

  @Test
  void symmetricKeySignsWithHmac() throws Exception {
    final List<String> calls = new ArrayList<>();
    final SymmetricKeyResolver resolver = (applicationId, peerId) -> {
      calls.add(applicationId + " " + peerId);
      return CLIENT_ID.equals(applicationId) && OP.equals(peerId) ? new SymmetricKey(new Secret(SECRET)) : null;
    };
    final ApplicationKeys keys = new ApplicationKeys(List.of(credential(rsa1, "rsa", null)), resolver, null, null);

    // Asymmetric keys come before the symmetric key in the default order
    assertThat(keys.sign(CLAIMS, null, clientAssertion(
        List.of(JWSAlgorithm.HS256, JWSAlgorithm.HS512, JWSAlgorithm.RS256), CLIENT_ID)).getHeader().getAlgorithm())
        .isEqualTo(JWSAlgorithm.RS256);
    assertThat(calls).containsExactly(CLIENT_ID + " " + OP);

    final SignedJWT jwt = keys.sign(CLAIMS, null, clientAssertion(List.of(JWSAlgorithm.HS256), CLIENT_ID));
    assertThat(jwt.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.HS256);
    assertThat(jwt.getHeader().getKeyID()).isNull();
    assertThat(jwt.verify(new MACVerifier(SECRET))).isTrue();

    // No key for the registration
    assertThatThrownBy(() -> keys.sign(CLAIMS, null, clientAssertion(List.of(JWSAlgorithm.HS256), "other")))
        .isInstanceOf(KeySelectionException.class)
        .hasMessageContaining("any of");
    assertThatThrownBy(() -> keys.sign(CLAIMS, null, new SigningRequirements("id_token", JWSAlgorithm.HS256, true,
        null, null, null, "other", OP)))
        .isInstanceOf(KeySelectionException.class)
        .hasMessageContaining("no symmetric key for the application other and the peer " + OP);

    // Without identifiers, the resolver is not called
    calls.clear();
    assertThatThrownBy(() -> keys.sign(CLAIMS, null, new SigningRequirements("id_token", JWSAlgorithm.HS256, true,
        null, null, null, null, null)))
        .isInstanceOf(KeySelectionException.class)
        .hasMessageContaining("no application and peer");
    assertThat(calls).isEmpty();

    // Not called when no symmetric algorithm is possible
    keys.sign(CLAIMS, null, clientAssertion(List.of(JWSAlgorithm.RS256), CLIENT_ID));
    assertThat(calls).isEmpty();

    final ApplicationKeys shortSecret =
        new ApplicationKeys((applicationId, peerId) -> new SymmetricKey(new Secret("too short")), null, null);
    assertThatThrownBy(() -> shortSecret.sign(CLAIMS, null, clientAssertion(List.of(JWSAlgorithm.HS256), CLIENT_ID)))
        .isInstanceOf(KeySelectionException.class)
        .hasMessageContaining("HS256");
  }

  @Test
  void onlySymmetricKeys() throws Exception {
    final ApplicationKeys keys = new ApplicationKeys((applicationId, peerId) -> new SymmetricKey(new Secret(SECRET)),
        null, null);
    assertThat(keys.getJwkSet().getKeys()).isEmpty();
    assertThat(keys.sign(CLAIMS, null, clientAssertion(null, CLIENT_ID)).getHeader().getAlgorithm())
        .isEqualTo(JWSAlgorithm.HS256);
    assertThatThrownBy(() -> keys.sign(CLAIMS, null, requestObjectSigning()))
        .isInstanceOf(KeySelectionException.class);

    assertThatThrownBy(() -> new ApplicationKeys(List.of(), null, null, null))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new SigningRequirements("id_token", null, false, null, null, null, CLIENT_ID, null))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new EncryptionRequirements("id_token", null, null, false, null, null, null, null, null,
        OP)).isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void resolverExceptionIsPassedOn() {
    final ApplicationKeys keys = new ApplicationKeys((applicationId, peerId) -> {
      throw new IllegalStateException("store unavailable");
    }, null, null);
    assertThatThrownBy(() -> keys.sign(CLAIMS, null, clientAssertion(null, CLIENT_ID)))
        .isInstanceOf(IllegalStateException.class)
        .hasMessage("store unavailable");
  }

  @Test
  void registeredAlgorithmThatIsNotBindingFallsBack() throws Exception {
    final ApplicationKeys keys = keys(credential(ec256, "ec", null));
    assertThat(keys.sign(CLAIMS, null, new SigningRequirements("request_object", JWSAlgorithm.RS256, false,
        List.of(JWSAlgorithm.RS256, JWSAlgorithm.ES256), null, null, null, null)).getHeader().getAlgorithm())
        .isEqualTo(JWSAlgorithm.ES256);
    final ApplicationKeys rsa = keys(credential(rsa1, "rsa", null));
    assertThat(rsa.sign(CLAIMS, null, new SigningRequirements("request_object", JWSAlgorithm.PS384, false,
        List.of(JWSAlgorithm.RS256), null, null, null, null)).getHeader().getAlgorithm())
        .isEqualTo(JWSAlgorithm.PS384);
  }

  @Test
  void selectorMustReturnACandidate() {
    final ApplicationKeys keys = new ApplicationKeys(
        new PkiCredentialCollection(List.of(credential(rsa1, "rsa", null))), null,
        (candidates, requirements) -> new SigningCandidate(JWSAlgorithm.HS256, null,
            new SymmetricKey(new Secret(SECRET))),
        null);
    assertThatThrownBy(() -> keys.sign(CLAIMS, null,
        new SigningRequirements("id_token", null, false, null, null, null, null, null)))
        .isInstanceOf(KeySelectionException.class)
        .hasMessageContaining("not one of the candidates");
  }

  @Test
  void noFittingAlgorithmFails() {
    final ApplicationKeys keys = keys(credential(ec256, "ec", null));
    assertThatThrownBy(() -> keys.sign(CLAIMS, null, new SigningRequirements("id_token", null, false,
        List.of(JWSAlgorithm.RS256, JWSAlgorithm.EdDSA), null, null, null, null)))
        .isInstanceOf(KeySelectionException.class)
        .hasMessageContaining("any of");
    final ApplicationKeys own = new ApplicationKeys(
        new PkiCredentialCollection(List.of(credential(ec256, "ec", null))), null,
        new OrderedSigningAlgorithmSelector(List.of(JWSAlgorithm.RS256)), null);
    assertThatThrownBy(() -> own.sign(CLAIMS, null,
        new SigningRequirements("id_token", null, false, null, null, null, null, null)))
        .isInstanceOf(KeySelectionException.class)
        .hasMessageContaining("is in the order");
  }

  // Encryption

  @Test
  void bindingEncryptionUsesRegisteredValuesAndDefaultMethod() throws Exception {
    final PkiCredential rpEncryption = credential(rsa2, "rp-enc", PkiCredential.Metadata.USAGE_ENCRYPTION);
    final ApplicationKeys rp = keys(credential(ec256, "rp-sig", PkiCredential.Metadata.USAGE_SIGNING), rpEncryption);
    final ApplicationKeys op = keys(credential(rsa1, "op", null));
    final SignedJWT idToken = op.sign(CLAIMS, null, idTokenSigning());

    final JWEObject jwe = op.encrypt(idToken, new EncryptionRequirements("id_token", JWEAlgorithm.RSA_OAEP_256, null,
        true, List.of(JWEAlgorithm.ECDH_ES), null, EncryptionMethod.A128CBC_HS256, null, null, null), rp.getJwkSet());
    assertThat(jwe.getHeader().getAlgorithm()).isEqualTo(JWEAlgorithm.RSA_OAEP_256);
    assertThat(jwe.getHeader().getEncryptionMethod()).isEqualTo(EncryptionMethod.A128CBC_HS256);
    assertThat(jwe.getHeader().getKeyID()).isEqualTo("rp-enc");
    assertThat(jwe.getHeader().getContentType()).isEqualTo("JWT");

    final Payload payload = rp.decrypt(JWEObject.parse(jwe.serialize()));
    assertThat(payload.toSignedJWT().getJWTClaimsSet().getIssuer()).isEqualTo("https://op.example.com");
  }

  @Test
  void claimsAreEncryptedWithoutSigning() throws Exception {
    final ApplicationKeys rp = keys(credential(rsa2, "rp-enc", PkiCredential.Metadata.USAGE_ENCRYPTION));
    final ApplicationKeys op = keys(credential(rsa1, "op", null));
    final EncryptionRequirements userInfo = EncryptionRequirements.builder("userinfo")
        .registeredAlgorithm(JWEAlgorithm.RSA_OAEP_256)
        .binding(true)
        .defaultMethod(EncryptionMethod.A128CBC_HS256)
        .build();

    final EncryptedJWT jwt = op.encrypt(CLAIMS, userInfo, rp.getJwkSet());
    assertThat(jwt.getHeader().getAlgorithm()).isEqualTo(JWEAlgorithm.RSA_OAEP_256);
    assertThat(jwt.getHeader().getKeyID()).isEqualTo("rp-enc");
    assertThat(jwt.getHeader().getContentType()).isNull();

    final Payload payload = rp.decrypt(JWEObject.parse(jwt.serialize()));
    assertThat(JWTClaimsSet.parse(payload.toJSONObject()).getIssuer()).isEqualTo("https://op.example.com");

    assertThat(op.encryptIfPossible(CLAIMS, noEncryptionLists(), new JWKSet(rsaKey("sig", KeyUse.SIGNATURE))))
        .isNull();
    assertThat(op.encryptIfPossible(CLAIMS, noEncryptionLists(), rp.getJwkSet())).isNotNull();
    assertThatThrownBy(() -> op.encrypt(CLAIMS, userInfo, new JWKSet(rsaKey("sig", KeyUse.SIGNATURE))))
        .isInstanceOf(KeySelectionException.class);
  }

  @Test
  void bindingEncryptionWithoutFittingKeyFails() throws Exception {
    final ApplicationKeys op = keys(credential(rsa1, "op", null));
    final SignedJWT idToken = op.sign(CLAIMS, null, idTokenSigning());
    final JWKSet rpKeys = new JWKSet(ecKey());
    final EncryptionRequirements requirements = new EncryptionRequirements("id_token", JWEAlgorithm.RSA_OAEP_256,
        EncryptionMethod.A256GCM, true, null, null, EncryptionMethod.A128CBC_HS256, null, null, null);
    assertThatThrownBy(() -> op.encrypt(idToken, requirements, rpKeys))
        .isInstanceOf(KeySelectionException.class)
        .hasMessageContaining("RSA-OAEP-256")
        .hasMessageContaining("registered");
    assertThatThrownBy(() -> new EncryptionRequirements("id_token", null, null, true, null, null, null, null, null,
        null))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> op.encrypt(idToken, new EncryptionRequirements("id_token", JWEAlgorithm.A128GCMKW, null,
        true, null, null, EncryptionMethod.A128CBC_HS256, null, null, null), rpKeys))
        .isInstanceOf(KeySelectionException.class)
        .hasMessageContaining("not supported");
    assertThatThrownBy(() -> op.encrypt(idToken, new EncryptionRequirements("id_token", JWEAlgorithm.RSA_OAEP_256,
        null, true, null, null, null, null, null, null), rpKeys))
        .isInstanceOf(KeySelectionException.class)
        .hasMessageContaining("No encryption method");
  }

  @Test
  void peerOrderDecidesWithPeerList() throws Exception {
    final ApplicationKeys rp = keys(credential(rsa1, "rp", null));
    final SignedJWT requestObject = rp.sign(CLAIMS, null, requestObjectSigning());
    final JWKSet opKeys = new JWKSet(List.of(rsaKey("rsa", KeyUse.ENCRYPTION), ecKey()));

    final JWEObject jwe = rp.encrypt(requestObject, new EncryptionRequirements("request_object", null, null, false,
        List.of(JWEAlgorithm.ECDH_ES, JWEAlgorithm.RSA_OAEP_256),
        List.of(EncryptionMethod.A256GCM, EncryptionMethod.A128CBC_HS256), null, null, null, null), opKeys);
    assertThat(jwe.getHeader().getAlgorithm()).isEqualTo(JWEAlgorithm.ECDH_ES);
    assertThat(jwe.getHeader().getEncryptionMethod()).isEqualTo(EncryptionMethod.A256GCM);
    assertThat(jwe.getHeader().getKeyID()).isEqualTo("ec");
  }

  @Test
  @SuppressWarnings("deprecation")
  void defaultOrderPutsRsaBeforeEcWithoutPeerList() throws Exception {
    final ApplicationKeys rp = keys(credential(rsa1, "rp", null));
    final SignedJWT requestObject = rp.sign(CLAIMS, null, requestObjectSigning());
    final JWKSet opKeys = new JWKSet(List.of(ecKey(), rsaKey("rsa", KeyUse.ENCRYPTION)));

    final JWEObject jwe = rp.encrypt(requestObject, noEncryptionLists(), opKeys);
    assertThat(jwe.getHeader().getAlgorithm()).isEqualTo(JWEAlgorithm.RSA_OAEP);
    assertThat(jwe.getHeader().getEncryptionMethod()).isEqualTo(EncryptionMethod.A128CBC_HS256);
    assertThat(jwe.getHeader().getKeyID()).isEqualTo("rsa");

    final JWEObject ec = rp.encrypt(requestObject, noEncryptionLists(),
        new JWKSet(ecKey()));
    assertThat(ec.getHeader().getAlgorithm()).isEqualTo(JWEAlgorithm.ECDH_ES);
  }

  @Test
  void registeredValuesThatAreNotBindingAreUsedWhenPossible() throws Exception {
    final ApplicationKeys rp = keys(credential(rsa1, "rp", null));
    final SignedJWT requestObject = rp.sign(CLAIMS, null, requestObjectSigning());
    final JWKSet opKeys = new JWKSet(List.of(rsaKey("rsa", KeyUse.ENCRYPTION), ecKey()));

    final JWEObject registered = rp.encrypt(requestObject, new EncryptionRequirements("request_object",
        JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM, false, List.of(JWEAlgorithm.ECDH_ES,
        JWEAlgorithm.RSA_OAEP_256), null, EncryptionMethod.A128CBC_HS256, null, null, null), opKeys);
    assertThat(registered.getHeader().getAlgorithm()).isEqualTo(JWEAlgorithm.RSA_OAEP_256);
    assertThat(registered.getHeader().getEncryptionMethod()).isEqualTo(EncryptionMethod.A256GCM);

    // Not in the OP's list
    final JWEObject other = rp.encrypt(requestObject, new EncryptionRequirements("request_object",
        JWEAlgorithm.RSA_OAEP_512, null, false, List.of(JWEAlgorithm.ECDH_ES), null,
        EncryptionMethod.A128CBC_HS256, null, null, null), opKeys);
    assertThat(other.getHeader().getAlgorithm()).isEqualTo(JWEAlgorithm.ECDH_ES);
  }

  @Test
  void claimsAreMadeForTheChosenAlgorithm() throws Exception {
    final List<JWSAlgorithm> seen = new java.util.ArrayList<>();
    final SignedJWT jwt = keys(credential(ec384, "ec", null)).sign(algorithm -> {
      seen.add(algorithm);
      return new JWTClaimsSet.Builder().claim("alg_used", algorithm.getName()).build();
    }, null, clientAssertion(List.of(JWSAlgorithm.RS256, JWSAlgorithm.ES384), CLIENT_ID));
    assertThat(seen).containsExactly(JWSAlgorithm.ES384);
    assertThat(jwt.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.ES384);
    assertThat(jwt.getJWTClaimsSet().getStringClaim("alg_used")).isEqualTo("ES384");
  }

  @Test
  void defaultOrdersCoverAllSupportedValues() throws Exception {
    // A peer key that allows only RSA-OAEP-256, and no list from the peer
    final RSAKey only256 = new RSAKey.Builder(rsaKey("only-256", KeyUse.ENCRYPTION))
        .algorithm(JWEAlgorithm.RSA_OAEP_256).build();
    final ApplicationKeys keys = keys(credential(rsa1, "rp", null));
    final EncryptedJWT jwt = keys.encrypt(CLAIMS, noEncryptionLists(), new JWKSet(only256));
    assertThat(jwt.getHeader().getAlgorithm()).isEqualTo(JWEAlgorithm.RSA_OAEP_256);
    assertThat(jwt.getHeader().getEncryptionMethod()).isEqualTo(EncryptionMethod.A128CBC_HS256);

    // A raw 192-bit symmetric key, usable only with A192KW or dir with A192GCM
    final ApplicationKeys symmetric = new ApplicationKeys(
        (applicationId, peerId) -> new SymmetricKey(new SecretKeySpec(new byte[24], "AES")), null, null);
    final EncryptedJWT wrapped = symmetric.encrypt(CLAIMS, EncryptionRequirements.builder("request_object")
        .applicationId(CLIENT_ID)
        .peerId(OP)
        .build(), new JWKSet());
    assertThat(wrapped.getHeader().getAlgorithm()).isIn(JWEAlgorithm.DIR, JWEAlgorithm.A192KW);

    assertThat(new OrderedEncryptionAlgorithmSelector().getAlgorithmOrder())
        .containsExactlyInAnyOrderElementsOf(ApplicationKeys.SUPPORTED_ENCRYPTION_ALGORITHMS);
    assertThat(new OrderedEncryptionAlgorithmSelector().getMethodOrder())
        .containsExactlyInAnyOrderElementsOf(ApplicationKeys.SUPPORTED_ENCRYPTION_METHODS);
    assertThat(OrderedSigningAlgorithmSelector.DEFAULT_ORDER)
        .containsExactlyInAnyOrderElementsOf(ApplicationKeys.SUPPORTED_SIGNING_ALGORITHMS);
  }

  @Test
  void peerKeysArePreferredByAlgAndUse() throws Exception {
    final ApplicationKeys rp = keys(credential(rsa1, "rp", null));
    final SignedJWT requestObject = rp.sign(CLAIMS, null, requestObjectSigning());
    final EncryptionRequirements requirements = new EncryptionRequirements("request_object", null, null, false,
        List.of(JWEAlgorithm.RSA_OAEP_256), null, null, null, null, null);

    final RSAKey signing = rsaKey("sig", KeyUse.SIGNATURE);
    final RSAKey noUse = rsaKey("no-use", null);
    final RSAKey encryption = rsaKey("enc", KeyUse.ENCRYPTION);
    final RSAKey withAlg = new RSAKey.Builder(rsaKey("alg", null)).algorithm(JWEAlgorithm.RSA_OAEP_256).build();
    final RSAKey otherAlg = new RSAKey.Builder(rsaKey("other-alg", KeyUse.ENCRYPTION))
        .algorithm(JWEAlgorithm.RSA_OAEP_512).build();
    final RSAKey signOps = new RSAKey.Builder(rsaKey("sign-ops", null))
        .keyOperations(Set.of(KeyOperation.VERIFY)).build();

    assertThat(kid(rp.encrypt(requestObject, requirements,
        new JWKSet(List.of(signing, noUse, encryption, withAlg))))).isEqualTo("alg");
    assertThat(kid(rp.encrypt(requestObject, requirements,
        new JWKSet(List.of(signing, noUse, encryption, otherAlg))))).isEqualTo("enc");
    assertThat(kid(rp.encrypt(requestObject, requirements,
        new JWKSet(List.of(signing, signOps, noUse))))).isEqualTo("no-use");
    assertThat(rp.encryptIfPossible(requestObject, requirements,
        new JWKSet(List.of(signing, signOps, otherAlg)))).isNull();
  }

  @Test
  void encryptIfPossibleGivesNullWhenNotPossible() throws Exception {
    final ApplicationKeys rp = keys(credential(rsa1, "rp", null));
    final SignedJWT requestObject = rp.sign(CLAIMS, null, requestObjectSigning());
    assertThat(rp.encryptIfPossible(requestObject, noEncryptionLists(),
        new JWKSet(rsaKey("sig", KeyUse.SIGNATURE)))).isNull();
    assertThatThrownBy(() -> rp.encrypt(requestObject, noEncryptionLists(),
        new JWKSet(rsaKey("sig", KeyUse.SIGNATURE))))
        .isInstanceOf(KeySelectionException.class)
        .hasMessageContaining("request_object");
    assertThat(rp.encryptIfPossible(requestObject, noEncryptionLists(),
        new JWKSet(rsaKey("enc", KeyUse.ENCRYPTION)))).isNotNull();
  }

  @Test
  void symmetricKeyEncryptsAndDecryptsWithDir() throws Exception {
    final SymmetricKeyResolver resolver = (applicationId, peerId) -> new SymmetricKey(new Secret(SECRET));
    final ApplicationKeys op = new ApplicationKeys(List.of(credential(rsa1, "op", null)), resolver, null, null);
    final ApplicationKeys rp = new ApplicationKeys(List.of(credential(rsa2, "rp", null)), resolver, null, null);
    final SignedJWT idToken = op.sign(CLAIMS, null, idTokenSigning());

    // The OP's identifiers are its issuer and the client's client_id
    final JWEObject jwe = op.encrypt(idToken, new EncryptionRequirements("id_token", JWEAlgorithm.DIR, null, true,
        null, null, EncryptionMethod.A128CBC_HS256, null, OP, CLIENT_ID), new JWKSet());
    assertThat(jwe.getHeader().getKeyID()).isNull();

    // The RP's identifiers are its client_id and the OP's issuer
    assertThat(rp.decrypt(JWEObject.parse(jwe.serialize()), CLIENT_ID, OP).toSignedJWT().getJWTClaimsSet()
        .getIssuer()).isEqualTo("https://op.example.com");
    assertThatThrownBy(() -> rp.decrypt(JWEObject.parse(jwe.serialize())))
        .isInstanceOf(KeySelectionException.class)
        .hasMessageContaining("symmetric key");
    assertThatThrownBy(() -> keys(credential(rsa2, "rp", null)).decrypt(JWEObject.parse(jwe.serialize()), CLIENT_ID,
        OP))
        .isInstanceOf(KeySelectionException.class)
        .hasMessageContaining("there is none for the application " + CLIENT_ID);

    // Binding dir without a symmetric key
    assertThatThrownBy(() -> keys(credential(rsa1, "op", null)).encrypt(idToken, new EncryptionRequirements(
        "id_token", JWEAlgorithm.DIR, null, true, null, null, EncryptionMethod.A128CBC_HS256, null, OP, CLIENT_ID),
        new JWKSet()))
        .isInstanceOf(KeySelectionException.class)
        .hasMessageContaining("no symmetric key");

    // Without a peer list, asymmetric keys come before the symmetric key
    final EncryptionRequirements noLists = new EncryptionRequirements("id_token", null, null, false, null, null, null,
        null, OP, CLIENT_ID);
    assertThat(op.encrypt(idToken, noLists, rp.getJwkSet()).getHeader().getAlgorithm())
        .isNotEqualTo(JWEAlgorithm.DIR);
    assertThat(op.encrypt(idToken, noLists, new JWKSet()).getHeader().getAlgorithm()).isEqualTo(JWEAlgorithm.DIR);
  }

  @Test
  void encryptionSelectorMustReturnACandidate() throws Exception {
    final ApplicationKeys rp = new ApplicationKeys(
        new PkiCredentialCollection(List.of(credential(rsa1, "rp", null))), null,
        null, (candidates, requirements) -> new EncryptionCandidate(JWEAlgorithm.DIR, EncryptionMethod.A128GCM, null,
        new SymmetricKey(new Secret(SECRET))));
    final SignedJWT requestObject = rp.sign(CLAIMS, null, requestObjectSigning());
    final JWKSet opKeys = new JWKSet(rsaKey("enc", KeyUse.ENCRYPTION));
    assertThatThrownBy(() -> rp.encrypt(requestObject, noEncryptionLists(), opKeys))
        .isInstanceOf(KeySelectionException.class)
        .hasMessageContaining("not one of the candidates");
    assertThat(rp.encryptIfPossible(requestObject, noEncryptionLists(), opKeys)).isNull();
  }

  // Decryption

  @Test
  void decryptionWithoutKidTriesTheCandidates() throws Exception {
    final PkiCredential first = credential(rsa1, "first", PkiCredential.Metadata.USAGE_ENCRYPTION);
    final PkiCredential second = credential(rsa2, "second", PkiCredential.Metadata.USAGE_ENCRYPTION);
    first.getMetadata().setActiveFrom(Instant.now().minusSeconds(60));
    second.getMetadata().setActiveFrom(Instant.now().minusSeconds(3600));
    final ApplicationKeys rp = keys(first, second);

    final JWEObject jwe = new JWEObject(new JWEHeader(JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM),
        new Payload("secret"));
    jwe.encrypt(new RSAEncrypter((RSAPublicKey) rsa2.getPublic()));
    assertThat(rp.decrypt(JWEObject.parse(jwe.serialize())).toString()).isEqualTo("secret");
  }

  @Test
  void decryptionWithEcKey() throws Exception {
    final ApplicationKeys rp = keys(credential(ec256, "ec", PkiCredential.Metadata.USAGE_ENCRYPTION));
    final ApplicationKeys op = keys(credential(rsa1, "op", null));
    final JWEObject jwe = op.encrypt(op.sign(CLAIMS, null, idTokenSigning()), new EncryptionRequirements(
        "id_token", JWEAlgorithm.ECDH_ES_A256KW, EncryptionMethod.A256CBC_HS512, true, null, null, null, null, null,
        null),
        rp.getJwkSet());
    assertThat(jwe.getHeader().getKeyID()).isEqualTo("ec");
    assertThat(rp.decrypt(JWEObject.parse(jwe.serialize())).toSignedJWT()).isNotNull();
  }

  @Test
  void everySupportedAlgorithmAndMethodDecrypts() throws Exception {
    final SymmetricKeyResolver resolver = (applicationId, peerId) -> new SymmetricKey(new Secret(SECRET));
    final ApplicationKeys rsaRp = new ApplicationKeys(
        List.of(credential(rsa1, "rsa", PkiCredential.Metadata.USAGE_ENCRYPTION)), resolver, null, null);
    final ApplicationKeys ecRp = new ApplicationKeys(
        List.of(credential(ec384, "ec", PkiCredential.Metadata.USAGE_ENCRYPTION)), resolver, null, null);
    final ApplicationKeys op = new ApplicationKeys(List.of(credential(rsa2, "op", null)), resolver, null, null);
    final SignedJWT idToken = op.sign(CLAIMS, null, idTokenSigning());

    for (final JWEAlgorithm algorithm : ApplicationKeys.SUPPORTED_ENCRYPTION_ALGORITHMS) {
      final ApplicationKeys rp = JWEAlgorithm.Family.ECDH_ES.contains(algorithm) ? ecRp : rsaRp;
      for (final EncryptionMethod method : ApplicationKeys.SUPPORTED_ENCRYPTION_METHODS) {
        final JWEObject jwe = op.encrypt(idToken, new EncryptionRequirements("id_token", algorithm, method, true,
            null, null, null, null, OP, CLIENT_ID), rp.getJwkSet());
        assertThat(jwe.getHeader().getAlgorithm()).isEqualTo(algorithm);
        assertThat(jwe.getHeader().getEncryptionMethod()).isEqualTo(method);
        assertThat(rp.decrypt(JWEObject.parse(jwe.serialize()), CLIENT_ID, OP).toSignedJWT().getJWTClaimsSet()
            .getIssuer())
            .as("%s with %s", algorithm, method)
            .isEqualTo("https://op.example.com");
      }
    }
  }

  @Test
  @SuppressWarnings("deprecation")
  void decryptionFailures() throws Exception {
    final ApplicationKeys rp = keys(credential(rsa1, "rp", PkiCredential.Metadata.USAGE_ENCRYPTION),
        credential(ec256, "sig", PkiCredential.Metadata.USAGE_SIGNING));

    final JWEObject unknownKid = new JWEObject(new JWEHeader.Builder(JWEAlgorithm.RSA_OAEP_256,
        EncryptionMethod.A256GCM).keyID("unknown").build(), new Payload("secret"));
    unknownKid.encrypt(new RSAEncrypter((RSAPublicKey) rsa1.getPublic()));
    assertThatThrownBy(() -> rp.decrypt(JWEObject.parse(unknownKid.serialize())))
        .isInstanceOf(KeySelectionException.class)
        .hasMessageContaining("unknown");

    final JWEObject otherKey = new JWEObject(new JWEHeader(JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM),
        new Payload("secret"));
    otherKey.encrypt(new RSAEncrypter((RSAPublicKey) rsa2.getPublic()));
    assertThatThrownBy(() -> rp.decrypt(JWEObject.parse(otherKey.serialize())))
        .isInstanceOf(KeySelectionException.class)
        .hasMessageContaining("None of the 1 credentials");

    final JWEObject rsa15 = new JWEObject(new JWEHeader(JWEAlgorithm.RSA1_5, EncryptionMethod.A128CBC_HS256),
        new Payload("secret"));
    rsa15.encrypt(new RSAEncrypter((RSAPublicKey) rsa1.getPublic()));
    assertThatThrownBy(() -> rp.decrypt(JWEObject.parse(rsa15.serialize())))
        .isInstanceOf(KeySelectionException.class)
        .hasMessageContaining("not supported");

    // An EC signing credential is not used for decryption
    final JWEObject toSigningKey = new JWEObject(new JWEHeader(JWEAlgorithm.ECDH_ES, EncryptionMethod.A128GCM),
        new Payload("secret"));
    toSigningKey.encrypt(new ECDHEncrypter(
        (ECPublicKey) ec256.getPublic()));
    assertThatThrownBy(() -> rp.decrypt(JWEObject.parse(toSigningKey.serialize())))
        .isInstanceOf(KeySelectionException.class)
        .hasMessageContaining("None of the 0 credentials");
  }

  // Publishing

  @Test
  void useIsSetFromUsage() {
    final JWKSet jwkSet = keys(credential(rsa1, "sig", PkiCredential.Metadata.USAGE_SIGNING),
        credential(rsa2, "enc", PkiCredential.Metadata.USAGE_ENCRYPTION)).getJwkSet();
    assertThat(jwkSet.getKeyByKeyId("sig").getKeyUse()).isEqualTo(KeyUse.SIGNATURE);
    assertThat(jwkSet.getKeyByKeyId("enc").getKeyUse()).isEqualTo(KeyUse.ENCRYPTION);
    assertThat(jwkSet.getKeys()).noneMatch(JWK::isPrivate);
  }

  @Test
  void constructors() throws Exception {
    final PkiCredential rsa = credential(rsa1, "rsa", null);
    final PkiCredential ec = credential(ec256, "ec", null);
    final OrderedSigningAlgorithmSelector rsaFirst =
        new OrderedSigningAlgorithmSelector(List.of(JWSAlgorithm.RS256, JWSAlgorithm.ES256));
    final SigningRequirements requirements =
        new SigningRequirements("id_token", null, false, null, null, null, null, null);

    final ApplicationKeys single = new ApplicationKeys(rsa, null, null, null);
    assertThat(single.getCredentials().getCredentials()).containsExactly(rsa);

    final ApplicationKeys list = new ApplicationKeys(List.of(ec, rsa), null, rsaFirst, null);
    assertThat(list.getCredentials().getCredentials()).containsExactly(ec, rsa);
    assertThat(list.sign(CLAIMS, null, requirements).getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.RS256);
    assertThat(new ApplicationKeys(List.of(ec, rsa), null, null, null).sign(CLAIMS, null, requirements)
        .getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.ES256);

    final ApplicationKeys singleWithSelector =
        new ApplicationKeys(ec, null, (candidates, r) -> candidates.getLast(), null);
    assertThat(singleWithSelector.sign(CLAIMS, null, requirements).getHeader().getAlgorithm())
        .isEqualTo(JWSAlgorithm.ES256);
  }

  @Test
  void candidatesNeedExactlyOneKey() {
    assertThatThrownBy(() -> new SigningCandidate(JWSAlgorithm.RS256, null, null))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> new EncryptionCandidate(JWEAlgorithm.DIR, EncryptionMethod.A128GCM, rsaKey("k", null),
        new SymmetricKey(new Secret(SECRET)))).isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void signingRequirementsBuilder() {
    final SigningRequirements requirements = SigningRequirements.builder("id_token")
        .registeredAlgorithm(JWSAlgorithm.PS256)
        .binding(true)
        .supportedAlgorithms(List.of(JWSAlgorithm.ES256))
        .defaultAlgorithm(JWSAlgorithm.RS256)
        .peerMetadata(Map.of("client_id", CLIENT_ID))
        .applicationId(OP)
        .peerId(CLIENT_ID)
        .build();
    assertThat(requirements).isEqualTo(new SigningRequirements("id_token", JWSAlgorithm.PS256, true,
        List.of(JWSAlgorithm.ES256), JWSAlgorithm.RS256, Map.of("client_id", CLIENT_ID), OP, CLIENT_ID));

    final SigningRequirements defaults = SigningRequirements.builder("id_token").build();
    assertThat(defaults.binding()).isFalse();
    assertThat(defaults.registeredAlgorithm()).isNull();
    assertThat(defaults.peerMetadata()).isEmpty();

    assertThatThrownBy(() -> SigningRequirements.builder("id_token").applicationId(OP).build())
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> SigningRequirements.builder("id_token").binding(true).build())
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("registered");
  }

  @Test
  void encryptionRequirementsBuilder() {
    final EncryptionRequirements requirements = EncryptionRequirements.builder("request_object")
        .registeredAlgorithm(JWEAlgorithm.RSA_OAEP_256)
        .registeredMethod(EncryptionMethod.A256GCM)
        .binding(true)
        .supportedAlgorithms(List.of(JWEAlgorithm.ECDH_ES))
        .supportedMethods(List.of(EncryptionMethod.A128GCM))
        .defaultMethod(EncryptionMethod.A128CBC_HS256)
        .peerMetadata(Map.of("issuer", OP))
        .applicationId(CLIENT_ID)
        .peerId(OP)
        .build();
    assertThat(requirements).isEqualTo(new EncryptionRequirements("request_object", JWEAlgorithm.RSA_OAEP_256,
        EncryptionMethod.A256GCM, true, List.of(JWEAlgorithm.ECDH_ES), List.of(EncryptionMethod.A128GCM),
        EncryptionMethod.A128CBC_HS256, Map.of("issuer", OP), CLIENT_ID, OP));

    final EncryptionRequirements defaults = EncryptionRequirements.builder("request_object").build();
    assertThat(defaults.binding()).isFalse();
    assertThat(defaults.registeredAlgorithm()).isNull();
    assertThat(defaults.peerMetadata()).isEmpty();

    assertThatThrownBy(() -> EncryptionRequirements.builder("id_token").binding(true).build())
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> EncryptionRequirements.builder("id_token").peerId(OP).build())
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void selectorOrders() {
    assertThat(new OrderedSigningAlgorithmSelector().getOrder()).startsWith(JWSAlgorithm.ES256)
        .endsWith(JWSAlgorithm.HS512);
    assertThat(new OrderedEncryptionAlgorithmSelector(List.of(JWEAlgorithm.ECDH_ES), null).getAlgorithmOrder())
        .containsExactly(JWEAlgorithm.ECDH_ES);
    assertThat(new OrderedEncryptionAlgorithmSelector().getMethodOrder()).startsWith(EncryptionMethod.A128CBC_HS256);
    assertThat(new SigningRequirements("x", null, false, null, null, Map.of("issuer", "op"), null, null).peerMetadata())
        .containsEntry("issuer", "op");
  }

  private static SigningRequirements clientAssertion(final List<JWSAlgorithm> algorithms, final String clientId) {
    return SigningRequirements.builder("client_assertion")
        .supportedAlgorithms(algorithms)
        .applicationId(clientId)
        .peerId(OP)
        .build();
  }

  private static SigningRequirements idTokenSigning() {
    return SigningRequirements.builder("id_token").defaultAlgorithm(JWSAlgorithm.RS256).build();
  }

  private static SigningRequirements requestObjectSigning() {
    return SigningRequirements.builder("request_object").build();
  }

  private static EncryptionRequirements noEncryptionLists() {
    return EncryptionRequirements.builder("request_object").build();
  }

  private static String kid(final JWEObject jwe) {
    return jwe.getHeader().getKeyID();
  }

  private static ApplicationKeys keys(final PkiCredential... credentials) {
    return new ApplicationKeys(new PkiCredentialCollection(List.of(credentials)), null, null, null);
  }

  private static PkiCredential credential(final KeyPair keyPair, final String keyId, final String usage) {
    final PkiCredential credential = new BasicCredential(keyPair);
    credential.getMetadata().setKeyId(keyId);
    credential.getMetadata().setUsage(usage);
    return credential;
  }

  private static RSAKey rsaKey(final String keyId, final KeyUse use) {
    try {
      return new RSAKeyGenerator(2048).keyID(keyId).keyUse(use).generate().toPublicJWK();
    }
    catch (final Exception e) {
      throw new IllegalStateException(e);
    }
  }

  private static ECKey ecKey() {
    try {
      return new ECKeyGenerator(Curve.P_256).keyID("ec").keyUse(KeyUse.ENCRYPTION).generate().toPublicJWK();
    }
    catch (final Exception e) {
      throw new IllegalStateException(e);
    }
  }

}
