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
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.JWEObject;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.AESDecrypter;
import com.nimbusds.jose.crypto.DirectDecrypter;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jose.jwk.OctetSequenceKey;
import com.nimbusds.jose.jwk.gen.OctetSequenceKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.auth.Secret;
import org.junit.jupiter.api.Test;

import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link SymmetricKey}.
 *
 * @author Martin Lindström
 */
class SymmetricKeyTest {

  /** A client secret of 32 bytes. */
  private static final String SECRET = "0123456789abcdef0123456789abcdef";

  @Test
  void clientSecretSupportsMacByLength() {
    final SymmetricKey key = new SymmetricKey(new Secret(SECRET));
    assertThat(key.supports(JWSAlgorithm.HS256)).isTrue();
    assertThat(key.supports(JWSAlgorithm.HS384)).isFalse();
    assertThat(key.supports(JWSAlgorithm.RS256)).isFalse();
    assertThat(new SymmetricKey(new Secret("too short")).supports(JWSAlgorithm.HS256)).isFalse();
  }

  @Test
  void clientSecretSupportsEncryptionUpTo512Bits() {
    final SymmetricKey key = new SymmetricKey(new Secret("short"));
    assertThat(key.supports(JWEAlgorithm.DIR, EncryptionMethod.A128CBC_HS256)).isTrue();
    assertThat(key.supports(JWEAlgorithm.DIR, EncryptionMethod.A256CBC_HS512)).isTrue();
    assertThat(key.supports(JWEAlgorithm.A128KW, EncryptionMethod.A128GCM)).isTrue();
    assertThat(key.supports(JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A128GCM)).isFalse();
  }

  @Test
  void rawKeySupportsOnlyItsLength() throws Exception {
    final OctetSequenceKey key128 = new OctetSequenceKeyGenerator(128).generate();
    final SymmetricKey key = new SymmetricKey(key128);
    assertThat(key.supports(JWEAlgorithm.A128KW, EncryptionMethod.A256GCM)).isTrue();
    assertThat(key.supports(JWEAlgorithm.A256KW, EncryptionMethod.A256GCM)).isFalse();
    assertThat(key.supports(JWEAlgorithm.DIR, EncryptionMethod.A128GCM)).isTrue();
    assertThat(key.supports(JWEAlgorithm.DIR, EncryptionMethod.A128CBC_HS256)).isFalse();
    assertThat(key.supports(JWSAlgorithm.HS256)).isFalse();
    assertThat(new SymmetricKey(key128.toSecretKey()).supports(JWEAlgorithm.A128KW, EncryptionMethod.A128GCM)).isTrue();
  }

  @Test
  void encryptionKeyIsDerivedFromClientSecret() throws Exception {
    final byte[] octets = SECRET.getBytes(StandardCharsets.UTF_8);
    final SymmetricKey key = new SymmetricKey(new Secret(SECRET));

    // dir with A128CBC-HS256 needs 256 bits, the whole SHA-256 hash
    final byte[] sha256 = MessageDigest.getInstance("SHA-256").digest(octets);
    final JWEObject dir = encrypt(key, JWEAlgorithm.DIR, EncryptionMethod.A128CBC_HS256);
    dir.decrypt(new DirectDecrypter(new SecretKeySpec(sha256, "AES")));
    assertThat(dir.getPayload().toString()).isEqualTo("payload");

    // A128KW needs 128 bits, the left-most half of the SHA-256 hash
    final JWEObject kw = encrypt(key, JWEAlgorithm.A128KW, EncryptionMethod.A128GCM);
    kw.decrypt(new AESDecrypter(new SecretKeySpec(Arrays.copyOf(sha256, 16), "AES")));
    assertThat(kw.getPayload().toString()).isEqualTo("payload");

    // dir with A256CBC-HS512 needs 512 bits, the SHA-512 hash
    final byte[] sha512 = MessageDigest.getInstance("SHA-512").digest(octets);
    final JWEObject dir512 = encrypt(key, JWEAlgorithm.DIR, EncryptionMethod.A256CBC_HS512);
    dir512.decrypt(new DirectDecrypter(new SecretKeySpec(sha512, "AES")));
    assertThat(dir512.getPayload().toString()).isEqualTo("payload");

    // A192KW needs 192 bits, the left-most bits of the SHA-256 hash
    final JWEObject kw192 = encrypt(key, JWEAlgorithm.A192KW, EncryptionMethod.A128GCM);
    kw192.decrypt(new AESDecrypter(new SecretKeySpec(Arrays.copyOf(sha256, 24), "AES")));
    assertThat(kw192.getPayload().toString()).isEqualTo("payload");

    // 384 bits come from SHA-384
    final byte[] sha384 = MessageDigest.getInstance("SHA-384").digest(octets);
    final JWEObject dir384 = encrypt(key, JWEAlgorithm.DIR, EncryptionMethod.A192CBC_HS384);
    dir384.decrypt(new DirectDecrypter(new SecretKeySpec(sha384, "AES")));
    assertThat(dir384.getPayload().toString()).isEqualTo("payload");
  }

  @Test
  void unsupportedUseFails() {
    final SymmetricKey key = new SymmetricKey(new Secret("too short"));
    assertThatThrownBy(() -> key.signer(JWSAlgorithm.HS256))
        .isInstanceOf(KeySelectionException.class)
        .hasMessageContaining("HS256");
    assertThatThrownBy(() -> key.encrypter(JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A128GCM))
        .isInstanceOf(KeySelectionException.class);
  }

  @Test
  void erasedSecretIsRejected() {
    final Secret secret = new Secret(SECRET);
    secret.erase();
    assertThatThrownBy(() -> new SymmetricKey(secret)).isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void toStringHidesTheValue() throws Exception {
    assertThat(new SymmetricKey(new Secret(SECRET)).toString()).isEqualTo("SymmetricKey[client_secret]");
    assertThat(new SymmetricKey(new OctetSequenceKeyGenerator(256).generate()).toString())
        .isEqualTo("SymmetricKey[256 bits]");
  }

  private static JWEObject encrypt(final SymmetricKey key, final JWEAlgorithm algorithm, final EncryptionMethod method)
      throws Exception {
    final JWEObject jwe = new JWEObject(new JWEHeader(algorithm, method), new Payload("payload"));
    jwe.encrypt(key.encrypter(algorithm, method));
    return JWEObject.parse(jwe.serialize());
  }

  @Test
  void erasingTheSourceDoesNotChangeTheKey() throws Exception {
    final Secret secret = new Secret(SECRET);
    final SymmetricKey key = new SymmetricKey(secret);
    secret.erase();
    final SignedJWT jwt =
        new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), new JWTClaimsSet.Builder().issuer("x").build());
    jwt.sign(key.signer(JWSAlgorithm.HS256));
    assertThat(jwt.verify(new MACVerifier(SECRET))).isTrue();
    assertThat(jwt.verify(new MACVerifier(new byte[32]))).isFalse();
  }

}
