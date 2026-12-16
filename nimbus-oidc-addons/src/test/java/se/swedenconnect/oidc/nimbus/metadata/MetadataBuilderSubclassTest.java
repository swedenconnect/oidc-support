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

import com.nimbusds.oauth2.sdk.ResponseType;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.openid.connect.sdk.SubjectType;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for subclasses of the abstract metadata builders that build another type of object than the Nimbus
 * metadata classes.
 *
 * @author Martin Lindström
 */
class MetadataBuilderSubclassTest {

  @Test
  void relyingPartySubclassKeepsItsTypeThroughChainedCalls() {
    // Each call returns MapRelyingPartyBuilder, or the call to note(...) after it would not compile.
    final Map<String, Object> metadata = new MapRelyingPartyBuilder()
        .note("first")
        .description("A service")
        .note("after a method of AbstractMetadataBuilder")
        .description("En tjänst", "sv")
        .note("after a method of AbstractMetadataBuilder with a language")
        .redirectUris(List.of(URI.create("https://rp.example.com/cb")))
        .note("after a method of AbstractRelyingPartyMetadataBuilder")
        .parameter("custom", "value")
        .note("last")
        .build();

    assertThat(metadata)
        .containsEntry("description", "A service")
        .containsEntry("description#sv", "En tjänst")
        .containsEntry("redirect_uris", List.of("https://rp.example.com/cb"))
        .containsEntry("custom", "value")
        .containsEntry("note", "last");
  }

  @Test
  void openIdProviderSubclassKeepsItsTypeThroughChainedCalls() {
    // Each call returns MapOpenIdProviderBuilder, or the call to note(...) after it would not compile.
    final Map<String, Object> metadata = new MapOpenIdProviderBuilder()
        .issuer(new Issuer("https://op.example.com"))
        .note("first")
        .organizationName("Example AB")
        .note("after a method of AbstractMetadataBuilder")
        .responseTypesSupported(List.of(ResponseType.CODE))
        .note("after a method of AbstractOpenIdProviderMetadataBuilder")
        .subjectTypesSupported(List.of(SubjectType.PUBLIC))
        .note("last")
        .build();

    assertThat(metadata)
        .containsEntry("issuer", "https://op.example.com")
        .containsEntry("organization_name", "Example AB")
        .containsEntry("response_types_supported", List.of("code"))
        .containsEntry("subject_types_supported", List.of("public"))
        .containsEntry("note", "last");
  }

  @Test
  void subclassCanCopyABuilderOfAnotherType() {
    final OIDCProviderMetadataBuilder nimbusBuilder = new OIDCProviderMetadataBuilder()
        .issuer(new Issuer("https://op.example.com"))
        .organizationName("Example AB");
    final Map<String, Object> metadata = new MapOpenIdProviderBuilder(nimbusBuilder)
        .note("copy")
        .build();
    assertThat(metadata)
        .containsEntry("issuer", "https://op.example.com")
        .containsEntry("organization_name", "Example AB")
        .containsEntry("note", "copy");
    assertThat(nimbusBuilder.toMap()).doesNotContainKey("note");
  }

  @Test
  void subclassReportsInvalidMetadata() {
    final MapOpenIdProviderBuilder builder = new MapOpenIdProviderBuilder().organizationName("Example AB");
    assertThatThrownBy(builder::build)
        .isInstanceOf(MetadataException.class)
        .hasMessage("issuer is required");
    assertThatThrownBy(builder::buildMap).isInstanceOf(MetadataException.class);
  }

  @Test
  void buildMapUsesTheBuildOfTheSubclass() {
    final MapRelyingPartyBuilder builder = new MapRelyingPartyBuilder().clientName("Example");
    assertThat(builder.buildMap()).isEqualTo(builder.toMap());
    assertThat(builder.builds).isEqualTo(1);
  }

  /**
   * Builds Relying Party metadata as a map, and adds a method of its own.
   */
  private static class MapRelyingPartyBuilder
      extends AbstractRelyingPartyMetadataBuilder<MapRelyingPartyBuilder, Map<String, Object>> {

    private int builds = 0;

    @NonNull MapRelyingPartyBuilder note(final @Nullable String note) {
      return this.parameter("note", note);
    }

    @Override
    protected @NonNull MapRelyingPartyBuilder self() {
      return this;
    }

    @Override
    public @NonNull Map<String, Object> build() throws MetadataException {
      this.builds++;
      return this.toMap();
    }
  }

  /**
   * Builds OpenID Provider metadata as a map, and adds a method of its own.
   */
  private static class MapOpenIdProviderBuilder
      extends AbstractOpenIdProviderMetadataBuilder<MapOpenIdProviderBuilder, Map<String, Object>> {

    MapOpenIdProviderBuilder() {
    }

    MapOpenIdProviderBuilder(final @NonNull AbstractOpenIdProviderMetadataBuilder<?, ?> builder) {
      super(builder);
    }

    @NonNull MapOpenIdProviderBuilder note(final @Nullable String note) {
      return this.parameter("note", note);
    }

    @Override
    protected @NonNull MapOpenIdProviderBuilder self() {
      return this;
    }

    @Override
    public @NonNull Map<String, Object> build() throws MetadataException {
      final Map<String, Object> metadata = this.toMap();
      if (!metadata.containsKey("issuer")) {
        throw new MetadataException("issuer is required");
      }
      return metadata;
    }
  }

}
