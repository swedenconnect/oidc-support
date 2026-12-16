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
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata;
import net.minidev.json.JSONObject;
import org.jspecify.annotations.NonNull;

import java.util.Map;

/**
 * Builder for OpenID Provider metadata, which builds an {@link OIDCProviderMetadata}.
 *
 * @author Martin Lindström
 */
public class OIDCProviderMetadataBuilder
    extends AbstractOpenIdProviderMetadataBuilder<OIDCProviderMetadataBuilder, OIDCProviderMetadata> {

  /**
   * Default constructor.
   */
  public OIDCProviderMetadataBuilder() {
  }

  /**
   * Constructor setting the parameters of the given metadata. The values are copied, and a {@code null} value is
   * ignored.
   *
   * @param metadata the metadata, with parameter names as keys and JSON values (string, number, boolean, list, or
   *     map) as values
   */
  public OIDCProviderMetadataBuilder(final @NonNull Map<String, ?> metadata) {
    super(metadata);
  }

  /**
   * Copy constructor. The new builder gets a copy of the parameters of the given builder.
   *
   * @param builder the OpenID Provider metadata builder to copy
   */
  public OIDCProviderMetadataBuilder(final @NonNull AbstractOpenIdProviderMetadataBuilder<?, ?> builder) {
    super(builder);
  }

  /** {@inheritDoc} */
  @Override
  protected @NonNull OIDCProviderMetadataBuilder self() {
    return this;
  }

  /**
   * Builds the Nimbus metadata object. Parameters that the Nimbus SDK does not know are kept as custom parameters.
   * The Nimbus SDK requires {@code issuer}, {@code subject_types_supported}, and one of {@code jwks},
   * {@code jwks_uri}, and {@code signed_jwks_uri}.
   *
   * @return the Nimbus metadata object
   * @throws MetadataException if a required parameter is missing, or a parameter has an invalid value
   */
  @Override
  public @NonNull OIDCProviderMetadata build() throws MetadataException {
    try {
      return OIDCProviderMetadata.parse(new JSONObject(this.toMap()));
    }
    catch (final ParseException e) {
      throw new MetadataException("Invalid OpenID Provider metadata: " + e.getMessage(), e);
    }
  }

}
