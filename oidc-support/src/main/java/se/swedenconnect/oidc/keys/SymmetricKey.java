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
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEDecrypter;
import com.nimbusds.jose.JWEEncrypter;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.crypto.AESDecrypter;
import com.nimbusds.jose.crypto.AESEncrypter;
import com.nimbusds.jose.crypto.DirectDecrypter;
import com.nimbusds.jose.crypto.DirectEncrypter;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.jwk.OctetSequenceKey;
import com.nimbusds.oauth2.sdk.auth.Secret;
import org.jspecify.annotations.NonNull;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Map;
import java.util.Objects;

/**
 * A symmetric key shared with one peer, used for the {@code HS} signing algorithms and for the {@code dir} and
 * {@code A*KW} encryption algorithms.
 * <p>
 * A key made from a {@code client_secret} follows OpenID Connect Core 1.0, Sections 10.1 and 10.2. The MAC key is the
 * octets of the UTF-8 representation of the secret, and the encryption key is the left-most bits of the SHA-256,
 * SHA-384, or SHA-512 hash of those octets, depending on the key length the algorithm needs. A key made from an
 * {@link OctetSequenceKey} or a {@link SecretKey} is used as it is, and only with algorithms that need a key of its
 * length.
 * </p>
 * <p>
 * The {@code HS} algorithms need a key of at least as many bits as the hash, so a {@code client_secret} shorter than
 * 32 bytes cannot be used with {@code HS256}.
 * </p>
 *
 * @author Martin Lindström
 */
public final class SymmetricKey {

  /** The key lengths in bits of the AES key wrap algorithms. */
  private static final Map<JWEAlgorithm, Integer> KEY_WRAP_LENGTHS = Map.of(
      JWEAlgorithm.A128KW, 128, JWEAlgorithm.A192KW, 192, JWEAlgorithm.A256KW, 256);

  /** The minimum key lengths in bits of the MAC algorithms. */
  private static final Map<JWSAlgorithm, Integer> MAC_LENGTHS = Map.of(
      JWSAlgorithm.HS256, 256, JWSAlgorithm.HS384, 384, JWSAlgorithm.HS512, 512);

  /** The key octets, or the octets of the {@code client_secret}, a copy that erasing the source does not change. */
  private final byte[] key;

  /** Whether the key is a {@code client_secret}, from which the encryption keys are derived. */
  private final boolean clientSecret;

  /**
   * Creates a symmetric key from a {@code client_secret}.
   *
   * @param clientSecret the client secret
   * @throws IllegalArgumentException if the secret has no value, for example, because it has been erased
   */
  public SymmetricKey(final @NonNull Secret clientSecret) throws IllegalArgumentException {
    final byte[] value = Objects.requireNonNull(clientSecret, "clientSecret must not be null").getValueBytes();
    if (value == null || value.length == 0) {
      throw new IllegalArgumentException("The client secret has no value");
    }
    this.key = value.clone();
    this.clientSecret = true;
  }

  /**
   * Creates a symmetric key from a symmetric JWK.
   *
   * @param key the key
   */
  public SymmetricKey(final @NonNull OctetSequenceKey key) {
    this.key = Objects.requireNonNull(key, "key must not be null").toByteArray();
    this.clientSecret = false;
  }

  /**
   * Creates a symmetric key from a secret key.
   *
   * @param key the key
   * @throws IllegalArgumentException if the key cannot be encoded, for example, because it is held by an HSM
   */
  public SymmetricKey(final @NonNull SecretKey key) throws IllegalArgumentException {
    final byte[] encoded = Objects.requireNonNull(key, "key must not be null").getEncoded();
    if (encoded == null || encoded.length == 0) {
      throw new IllegalArgumentException("The secret key cannot be encoded");
    }
    this.key = encoded.clone();
    this.clientSecret = false;
  }

  /**
   * Tells whether the key can be used with a signing algorithm.
   *
   * @param algorithm the algorithm
   * @return whether the key can be used
   */
  public boolean supports(final @NonNull JWSAlgorithm algorithm) {
    final Integer length = MAC_LENGTHS.get(Objects.requireNonNull(algorithm, "algorithm must not be null"));
    return length != null && this.key.length * 8 >= length;
  }

  /**
   * Tells whether the key can be used with an encryption algorithm and an encryption method.
   *
   * @param algorithm the algorithm
   * @param method the encryption method
   * @return whether the key can be used
   */
  public boolean supports(final @NonNull JWEAlgorithm algorithm, final @NonNull EncryptionMethod method) {
    final int length = keyLength(algorithm, method);
    if (length == 0) {
      return false;
    }
    return this.clientSecret ? length <= 512 : this.key.length * 8 == length;
  }

  /**
   * Creates a signer for a signing algorithm.
   *
   * @param algorithm the algorithm
   * @return the signer
   * @throws JOSEException if the key cannot be used with the algorithm
   */
  @NonNull JWSSigner signer(final @NonNull JWSAlgorithm algorithm) throws JOSEException {
    if (!this.supports(algorithm)) {
      throw new KeySelectionException("The symmetric key cannot be used with " + algorithm);
    }
    return new MACSigner(this.key);
  }

  /**
   * Creates an encrypter for an encryption algorithm and an encryption method.
   *
   * @param algorithm the algorithm
   * @param method the encryption method
   * @return the encrypter
   * @throws JOSEException if the key cannot be used with the algorithm and the method
   */
  @NonNull JWEEncrypter encrypter(final @NonNull JWEAlgorithm algorithm, final @NonNull EncryptionMethod method)
      throws JOSEException {
    final SecretKey secretKey = this.encryptionKey(algorithm, method);
    return JWEAlgorithm.DIR.equals(algorithm) ? new DirectEncrypter(secretKey) : new AESEncrypter(secretKey);
  }

  /**
   * Creates a decrypter for an encryption algorithm and an encryption method.
   *
   * @param algorithm the algorithm
   * @param method the encryption method
   * @return the decrypter
   * @throws JOSEException if the key cannot be used with the algorithm and the method
   */
  @NonNull JWEDecrypter decrypter(final @NonNull JWEAlgorithm algorithm, final @NonNull EncryptionMethod method)
      throws JOSEException {
    final SecretKey secretKey = this.encryptionKey(algorithm, method);
    return JWEAlgorithm.DIR.equals(algorithm) ? new DirectDecrypter(secretKey) : new AESDecrypter(secretKey);
  }

  /**
   * Gives the key, without its value.
   */
  @Override
  public @NonNull String toString() {
    return this.clientSecret ? "SymmetricKey[client_secret]" : "SymmetricKey[%d bits]".formatted(this.key.length * 8);
  }

  /**
   * Gives the encryption key for an encryption algorithm and an encryption method.
   *
   * @param algorithm the algorithm
   * @param method the encryption method
   * @return the key
   * @throws KeySelectionException if the key cannot be used with the algorithm and the method
   */
  private @NonNull SecretKey encryptionKey(final @NonNull JWEAlgorithm algorithm,
      final @NonNull EncryptionMethod method) throws KeySelectionException {
    if (!this.supports(algorithm, method)) {
      throw new KeySelectionException("The symmetric key cannot be used with %s and %s".formatted(algorithm, method));
    }
    final int length = keyLength(algorithm, method);
    if (!this.clientSecret) {
      return new SecretKeySpec(this.key, "AES");
    }
    final String digestAlgorithm = length <= 256 ? "SHA-256" : length <= 384 ? "SHA-384" : "SHA-512";
    try {
      final byte[] hash = MessageDigest.getInstance(digestAlgorithm).digest(this.key);
      return new SecretKeySpec(Arrays.copyOf(hash, length / 8), "AES");
    }
    catch (final NoSuchAlgorithmException e) {
      throw new SecurityException(e);
    }
  }

  /**
   * Gives the length in bits of the key that an encryption algorithm needs.
   *
   * @param algorithm the algorithm
   * @param method the encryption method, which decides the length for {@code dir}
   * @return the length, or 0 if the algorithm does not use a symmetric key
   */
  private static int keyLength(final @NonNull JWEAlgorithm algorithm, final @NonNull EncryptionMethod method) {
    Objects.requireNonNull(algorithm, "algorithm must not be null");
    Objects.requireNonNull(method, "method must not be null");
    if (JWEAlgorithm.DIR.equals(algorithm)) {
      return method.cekBitLength();
    }
    return KEY_WRAP_LENGTHS.getOrDefault(algorithm, 0);
  }

}
