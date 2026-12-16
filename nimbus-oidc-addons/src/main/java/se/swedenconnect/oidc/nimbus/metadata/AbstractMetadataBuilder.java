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

import com.nimbusds.jose.Algorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.langtag.LangTag;
import com.nimbusds.langtag.LangTagException;
import com.nimbusds.oauth2.sdk.id.Identifier;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Function;

/**
 * Base class for the metadata builders. It holds the parameters that apply to the metadata of all entity types, and
 * any other parameter through {@link #parameter(String, Object)}. Most of these parameters are defined by OpenID
 * Federation 1.0, Sections 5.2.1 and 5.2.2, which allow them in the metadata of every entity type. Some of them are
 * also defined for Relying Parties by OpenID Connect Dynamic Client Registration 1.0, or for OpenID Providers by
 * OpenID Connect Discovery 1.0.
 * <p>
 * The parameters are kept as JSON values. {@link #buildMap()} checks the metadata and gives it as JSON,
 * {@link #toMap()} gives it without checks, for incomplete metadata, and {@link #build()} gives the built metadata
 * object.
 * </p>
 * <p>
 * The class is meant to be extended. A subclass gives its own type as {@code B} and returns {@code this} from
 * {@link #self()}, so that chained calls keep its type.
 * </p>
 * <p>
 * Parameters that take human-readable values may be given for a language, which gives a parameter name such as
 * {@code display_name#sv}.
 * </p>
 *
 * @param <B> the type of the builder
 * @param <T> the type of the built metadata object
 * @author Martin Lindström
 */
public abstract class AbstractMetadataBuilder<B extends AbstractMetadataBuilder<B, T>, T> {

  /**
   * The organization identifier parameter, defined by OpenID Federation Organization Identifier Metadata Parameter 1.0.
   */
  public static final @NonNull String ORGANIZATION_IDENTIFIER = "organization_identifier";

  /** The parameters, as JSON values. */
  private final Map<String, Object> parameters = new LinkedHashMap<>();

  /**
   * Default constructor.
   */
  protected AbstractMetadataBuilder() {
  }

  /**
   * Constructor setting the parameters of the given metadata. The values are copied, and a {@code null} value is
   * ignored.
   *
   * @param metadata the metadata, with parameter names as keys and JSON values (string, number, boolean, list, or
   *     map) as values
   */
  protected AbstractMetadataBuilder(final @NonNull Map<String, ?> metadata) {
    Objects.requireNonNull(metadata, "metadata must not be null").forEach((name, value) -> {
      if (value != null) {
        this.parameters.put(Objects.requireNonNull(name, "parameter name must not be null"), deepCopy(value));
      }
    });
  }

  /**
   * Copy constructor. The new builder gets a copy of the parameters of the given builder.
   *
   * @param builder the builder to copy
   */
  protected AbstractMetadataBuilder(final @NonNull AbstractMetadataBuilder<?, ?> builder) {
    this(Objects.requireNonNull(builder, "builder must not be null").parameters);
  }

  /**
   * Gives this builder, as its own type.
   *
   * @return this builder
   */
  protected abstract @NonNull B self();

  /**
   * Builds the metadata object.
   *
   * @return the metadata object
   * @throws MetadataException if a required parameter is missing, or a parameter has an invalid value
   */
  public abstract @NonNull T build() throws MetadataException;

  /**
   * Checks the metadata in the same way as {@link #build()}, and gives it as JSON with exactly the parameters that were
   * assigned. Use this for complete metadata that is published.
   *
   * @return a copy of the metadata
   * @throws MetadataException if a required parameter is missing, or a parameter has an invalid value
   */
  public @NonNull Map<String, Object> buildMap() throws MetadataException {
    this.build();
    return this.toMap();
  }

  /**
   * Gives the metadata as JSON, with parameter names as keys. Nothing is checked, so this also works for metadata
   * that is incomplete, for example, metadata that is merged with other metadata before it is used.
   *
   * @return a copy of the metadata
   */
  public @NonNull Map<String, Object> toMap() {
    final Map<String, Object> copy = new LinkedHashMap<>();
    this.parameters.forEach((name, value) -> copy.put(name, deepCopy(value)));
    return copy;
  }

  /**
   * Sets a parameter. A {@code null} value removes it.
   *
   * @param name the parameter name
   * @param value the value, which must be a JSON value (string, number, boolean, list, or map)
   * @return this builder
   */
  public @NonNull B parameter(final @NonNull String name, final @Nullable Object value) {
    Objects.requireNonNull(name, "name must not be null");
    if (value == null) {
      this.parameters.remove(name);
    }
    else {
      this.parameters.put(name, value);
    }
    return this.self();
  }

  /**
   * Sets a parameter for a language. A {@code null} value removes it.
   *
   * @param name the parameter name
   * @param languageTag the language tag, or {@code null} for a value without language
   * @param value the value, which must be a JSON value
   * @return this builder
   */
  public @NonNull B parameter(
      final @NonNull String name, final @Nullable LangTag languageTag, final @Nullable Object value) {
    return this.parameter(languageTag == null ? name : name + "#" + languageTag, value);
  }

  /**
   * Sets a parameter for a language. A {@code null} value removes it.
   *
   * @param name the parameter name
   * @param languageTag the language tag, for example, {@code sv}, or {@code null} for a value without language
   * @param value the value, which must be a JSON value
   * @return this builder
   * @throws IllegalArgumentException if the language tag is invalid
   */
  public @NonNull B parameter(
      final @NonNull String name, final @Nullable String languageTag, final @Nullable Object value)
      throws IllegalArgumentException {
    return this.parameter(name, languageTag == null ? null : toLangTag(languageTag), value);
  }

  /**
   * Sets {@code organization_name}, defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @param organizationName the organization name
   * @return this builder
   */
  public @NonNull B organizationName(final @Nullable String organizationName) {
    return this.parameter("organization_name", organizationName);
  }

  /**
   * Sets {@code organization_name} for a language. The parameter is defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @param organizationName the organization name
   * @param languageTag the language tag
   * @return this builder
   */
  public @NonNull B organizationName(final @Nullable String organizationName, final @NonNull LangTag languageTag) {
    return this.parameter(
        "organization_name", Objects.requireNonNull(languageTag, "languageTag must not be null"), organizationName);
  }

  /**
   * Sets {@code organization_name} for a language. The parameter is defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @param organizationName the organization name
   * @param languageTag the language tag, for example, {@code sv}
   * @return this builder
   * @throws IllegalArgumentException if the language tag is invalid
   */
  public @NonNull B organizationName(final @Nullable String organizationName, final @NonNull String languageTag)
      throws IllegalArgumentException {
    return this.organizationName(organizationName, toLangTag(languageTag));
  }

  /**
   * Sets {@code organization_identifier}, defined by OpenID Federation Organization Identifier Metadata Parameter 1.0
   * (OIDC Sweden), for example, {@code urn:glue:iso6523:0007:2021006883}.
   *
   * @param organizationIdentifier the organization identifier
   * @return this builder
   */
  public @NonNull B organizationIdentifier(final @Nullable String organizationIdentifier) {
    return this.parameter(ORGANIZATION_IDENTIFIER, organizationIdentifier);
  }

  /**
   * Sets {@code organization_uri}, defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @param organizationUri the URI of the organization's website
   * @return this builder
   */
  public @NonNull B organizationUri(final @Nullable URI organizationUri) {
    return this.parameter("organization_uri", toString(organizationUri));
  }

  /**
   * Sets {@code display_name}, defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @param displayName the display name
   * @return this builder
   */
  public @NonNull B displayName(final @Nullable String displayName) {
    return this.parameter("display_name", displayName);
  }

  /**
   * Sets {@code display_name} for a language. The parameter is defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @param displayName the display name
   * @param languageTag the language tag
   * @return this builder
   */
  public @NonNull B displayName(final @Nullable String displayName, final @NonNull LangTag languageTag) {
    return this.parameter(
        "display_name", Objects.requireNonNull(languageTag, "languageTag must not be null"), displayName);
  }

  /**
   * Sets {@code display_name} for a language. The parameter is defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @param displayName the display name
   * @param languageTag the language tag, for example, {@code sv}
   * @return this builder
   * @throws IllegalArgumentException if the language tag is invalid
   */
  public @NonNull B displayName(final @Nullable String displayName, final @NonNull String languageTag)
      throws IllegalArgumentException {
    return this.displayName(displayName, toLangTag(languageTag));
  }

  /**
   * Sets {@code description}, defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @param description the description
   * @return this builder
   */
  public @NonNull B description(final @Nullable String description) {
    return this.parameter("description", description);
  }

  /**
   * Sets {@code description} for a language. The parameter is defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @param description the description
   * @param languageTag the language tag
   * @return this builder
   */
  public @NonNull B description(final @Nullable String description, final @NonNull LangTag languageTag) {
    return this.parameter(
        "description", Objects.requireNonNull(languageTag, "languageTag must not be null"), description);
  }

  /**
   * Sets {@code description} for a language. The parameter is defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @param description the description
   * @param languageTag the language tag, for example, {@code sv}
   * @return this builder
   * @throws IllegalArgumentException if the language tag is invalid
   */
  public @NonNull B description(final @Nullable String description, final @NonNull String languageTag)
      throws IllegalArgumentException {
    return this.description(description, toLangTag(languageTag));
  }

  /**
   * Sets {@code keywords}, defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @param keywords the keywords
   * @return this builder
   */
  public @NonNull B keywords(final @Nullable List<String> keywords) {
    return this.parameter("keywords", copy(keywords));
  }

  /**
   * Sets {@code contacts}, defined by OpenID Federation 1.0, Section 5.2.2, and for Relying Parties also by
   * OpenID Connect Dynamic Client Registration 1.0, Section 2.
   *
   * @param contacts the contacts, for example, e-mail addresses
   * @return this builder
   */
  public @NonNull B contacts(final @Nullable List<String> contacts) {
    return this.parameter("contacts", copy(contacts));
  }

  /**
   * Sets {@code logo_uri}, defined by OpenID Federation 1.0, Section 5.2.2, and for Relying Parties also by
   * OpenID Connect Dynamic Client Registration 1.0, Section 2.
   *
   * @param logoUri the logo URI
   * @return this builder
   */
  public @NonNull B logoUri(final @Nullable URI logoUri) {
    return this.parameter("logo_uri", toString(logoUri));
  }

  /**
   * Sets {@code policy_uri}, defined by OpenID Federation 1.0, Section 5.2.2, and for Relying Parties also by
   * OpenID Connect Dynamic Client Registration 1.0, Section 2.
   *
   * @param policyUri the policy URI
   * @return this builder
   */
  public @NonNull B policyUri(final @Nullable URI policyUri) {
    return this.parameter("policy_uri", toString(policyUri));
  }

  /**
   * Sets {@code information_uri}, defined by OpenID Federation 1.0, Section 5.2.2.
   *
   * @param informationUri the information URI
   * @return this builder
   */
  public @NonNull B informationUri(final @Nullable URI informationUri) {
    return this.parameter("information_uri", toString(informationUri));
  }

  /**
   * Sets {@code jwks}, defined by OpenID Federation 1.0, Section 5.2.1, and for Relying Parties also by OpenID
   * Connect Dynamic Client Registration 1.0, Section 2. Only the public keys are included.
   *
   * @param jwks the JWK Set
   * @return this builder
   */
  public @NonNull B jwks(final @Nullable JWKSet jwks) {
    return this.parameter("jwks", jwks == null ? null : jwks.toPublicJWKSet().toJSONObject(true));
  }

  /**
   * Sets {@code jwks_uri}, defined by OpenID Federation 1.0, Section 5.2.1, for Relying Parties also by OpenID
   * Connect Dynamic Client Registration 1.0, Section 2, and for OpenID Providers also by OpenID Connect Discovery 1.0,
   * Section 3.
   *
   * @param jwksUri the JWK Set URI
   * @return this builder
   */
  public @NonNull B jwksUri(final @Nullable URI jwksUri) {
    return this.parameter("jwks_uri", toString(jwksUri));
  }

  /**
   * Sets {@code signed_jwks_uri}, defined by OpenID Federation 1.0, Section 5.2.1.
   *
   * @param signedJwksUri the signed JWK Set URI
   * @return this builder
   */
  public @NonNull B signedJwksUri(final @Nullable URI signedJwksUri) {
    return this.parameter("signed_jwks_uri", toString(signedJwksUri));
  }

  /**
   * Gives a URI as a string.
   *
   * @param uri the URI
   * @return the string, or {@code null}
   */
  protected static @Nullable String toString(final @Nullable URI uri) {
    return uri == null ? null : uri.toString();
  }

  /**
   * Gives an algorithm as its name.
   *
   * @param algorithm the algorithm
   * @return the name, or {@code null}
   */
  protected static @Nullable String toString(final @Nullable Algorithm algorithm) {
    return algorithm == null ? null : algorithm.getName();
  }

  /**
   * Gives an identifier as its value.
   *
   * @param identifier the identifier
   * @return the value, or {@code null}
   */
  protected static @Nullable String toString(final @Nullable Identifier identifier) {
    return identifier == null ? null : identifier.getValue();
  }

  /**
   * Gives a list of values as a list of JSON values.
   *
   * @param values the values
   * @param mapper gives the JSON value of a value
   * @param <V> the type of the values
   * @return the JSON values, or {@code null}
   */
  protected static <V> @Nullable List<Object> toList(
      final @Nullable List<V> values, final @NonNull Function<V, ?> mapper) {
    return values == null ? null : new ArrayList<>(values.stream().map(mapper).toList());
  }

  /**
   * Parses a language tag.
   *
   * @param languageTag the language tag
   * @return the language tag
   * @throws IllegalArgumentException if the language tag is invalid
   */
  protected static @NonNull LangTag toLangTag(final @NonNull String languageTag) throws IllegalArgumentException {
    Objects.requireNonNull(languageTag, "languageTag must not be null");
    try {
      final LangTag tag = LangTag.parse(languageTag);
      if (tag == null) {
        throw new IllegalArgumentException("Invalid language tag: '" + languageTag + "'");
      }
      return tag;
    }
    catch (final LangTagException e) {
      throw new IllegalArgumentException("Invalid language tag: '" + languageTag + "'", e);
    }
  }

  /**
   * Copies a list.
   *
   * @param values the list, or {@code null}
   * @return a modifiable copy, or {@code null}
   */
  private static @Nullable List<Object> copy(final @Nullable List<?> values) {
    return values == null ? null : new ArrayList<>(values);
  }

  /**
   * Copies a JSON value so that no list or map in it is shared with the original.
   *
   * @param value the value
   * @return the copy
   */
  private static @NonNull Object deepCopy(final @NonNull Object value) {
    if (value instanceof final Map<?, ?> map) {
      final Map<Object, Object> copy = new LinkedHashMap<>();
      map.forEach((k, v) -> copy.put(k, v == null ? null : deepCopy(v)));
      return copy;
    }
    if (value instanceof final List<?> list) {
      final List<Object> copy = new ArrayList<>();
      list.forEach(v -> copy.add(v == null ? null : deepCopy(v)));
      return copy;
    }
    return value;
  }

}
