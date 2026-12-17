![Logo](images/sweden-connect.png)

# Metadata

![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)

-----

## Table of Contents

1. [**Metadata Builders**](#metadata-builders)

    1.1. [Building Metadata](#building-metadata)

    1.2. [Only the Assigned Values](#only-the-assigned-values)

    1.3. [A Builder of Another Type](#a-builder-of-another-type)

2. [**Parameters from OpenID Federation 1.0**](#parameters-from-openid-federation)

<a name="metadata-builders"></a>
## 1. Metadata Builders

The `nimbus-oidc-addons` module has builders for Relying Party metadata and OpenID Provider metadata, in the package [se.swedenconnect.oidc.nimbus.metadata](https://github.com/swedenconnect/oidc-support/tree/main/nimbus-oidc-addons/src/main/java/se/swedenconnect/oidc/nimbus/metadata).

| Builder | Metadata | Builds |
| :--- | :--- | :--- |
| [OIDCClientMetadataBuilder](https://github.com/swedenconnect/oidc-support/blob/main/nimbus-oidc-addons/src/main/java/se/swedenconnect/oidc/nimbus/metadata/OIDCClientMetadataBuilder.java) | Relying Party | [OIDCClientMetadata](https://github.com/swedenconnect/oidc-support/blob/main/nimbus-oidc-addons/src/main/java/se/swedenconnect/oidc/nimbus/metadata/OIDCClientMetadata.java), see [Section 1.2](#only-the-assigned-values), [Only the Assigned Values](#only-the-assigned-values) |
| [OIDCProviderMetadataBuilder](https://github.com/swedenconnect/oidc-support/blob/main/nimbus-oidc-addons/src/main/java/se/swedenconnect/oidc/nimbus/metadata/OIDCProviderMetadataBuilder.java) | OpenID Provider | [OIDCProviderMetadata](https://github.com/swedenconnect/oidc-support/blob/main/nimbus-oidc-addons/src/main/java/se/swedenconnect/oidc/nimbus/metadata/OIDCProviderMetadata.java), see [Section 1.2](#only-the-assigned-values), [Only the Assigned Values](#only-the-assigned-values) |

The Relying Party builder has methods for the parameters of [OpenID Connect Dynamic Client Registration 1.0](https://openid.net/specs/openid-connect-registration-1_0.html), [Section 2](https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata), for `scope`, defined by [RFC 7591](https://www.rfc-editor.org/rfc/rfc7591.html), [Section 2](https://www.rfc-editor.org/rfc/rfc7591.html#section-2), for `post_logout_redirect_uris`, defined by [OpenID Connect RP-Initiated Logout 1.0](https://openid.net/specs/openid-connect-rpinitiated-1_0.html), [Section 3.1](https://openid.net/specs/openid-connect-rpinitiated-1_0.html#ClientMetadata), and for the parameters of [OpenID Connect Relying Party Metadata Choices 1.0](https://openid.net/specs/openid-connect-rp-metadata-choices-1_0.html), [Section 2](https://openid.net/specs/openid-connect-rp-metadata-choices-1_0.html#section-2), whose single-valued parameter the builder also has a method for. These give all the values that the Relying Party supports, for example, `id_token_signing_alg_values_supported` for `id_token_signed_response_alg`. The OpenID Provider builder has methods for the parameters of [OpenID Connect Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html), [Section 3](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata), for `end_session_endpoint`, defined by [OpenID Connect RP-Initiated Logout 1.0](https://openid.net/specs/openid-connect-rpinitiated-1_0.html), [Section 2.1](https://openid.net/specs/openid-connect-rpinitiated-1_0.html#OPMetadata), and for `code_challenge_methods_supported`, defined by [RFC 8414](https://www.rfc-editor.org/rfc/rfc8414.html), [Section 2](https://www.rfc-editor.org/rfc/rfc8414.html#section-2). Both builders also have methods for the parameters described in [Section 2](#parameters-from-openid-federation), [Parameters from OpenID Federation 1.0](#parameters-from-openid-federation), and for these parameters of the Swedish OpenID Connect profile:

- `organization_identifier`, defined by [OpenID Federation Organization Identifier Metadata Parameter 1.0](https://www.oidc.se/specifications/openid-federation-organization-identifier-1_0.html).

- For an OpenID Provider, the discovery parameters `https://id.oidc.se/disco/userMessageSupported`, `https://id.oidc.se/disco/userMessageSupportedMimeTypes`, and `https://id.oidc.se/disco/authnProviderSupported`, defined by [Authentication Request Parameter Extensions for the Swedish OpenID Connect Profile](https://www.oidc.se/specifications/request-parameter-extensions-1_1.html), [Section 3](https://www.oidc.se/specifications/request-parameter-extensions-1_1.html#discovery-parameters).

Any other parameter is set with `parameter(name, value)`, where the value is a JSON value, that is a string, a number, a boolean, a list, or a map. A `null` value removes a parameter.

<a name="building-metadata"></a>
### 1.1. Building Metadata

Human-readable parameters can be given for a language, which gives a parameter name such as `client_name#sv`. The language tag is given as a Nimbus `LangTag` or as a string. A string is checked when it is given, and an invalid tag gives an `IllegalArgumentException`:

```java
final OIDCClientMetadata metadata = new OIDCClientMetadataBuilder()
    .clientName("Example service")
    .clientName("Exempeltjänst", "sv")
    .redirectUris(List.of(URI.create("https://rp.example.com/callback")))
    .tokenEndpointAuthMethod(ClientAuthenticationMethod.PRIVATE_KEY_JWT)
    .jwks(jwkSet)
    .build();
```

Only the public keys of a JWK Set given to `jwks` are included.

An OpenID Provider builder:

```java
final OIDCProviderMetadata metadata = new OIDCProviderMetadataBuilder()
    .issuer(new Issuer("https://op.example.com"))
    .authorizationEndpoint(URI.create("https://op.example.com/authorize"))
    .tokenEndpoint(URI.create("https://op.example.com/token"))
    .responseTypesSupported(List.of(ResponseType.CODE))
    .subjectTypesSupported(List.of(SubjectType.PUBLIC))
    .idTokenSigningAlgValuesSupported(List.of(JWSAlgorithm.RS256))
    .jwksUri(URI.create("https://op.example.com/jwks"))
    .build();
```

A builder can also be created from another builder for the same kind of entity, or from metadata given as a map, for example, the JSON of a Nimbus metadata object. The new builder gets a copy of the parameters, so later changes to one do not affect the other:

```java
final OIDCProviderMetadataBuilder copy = new OIDCProviderMetadataBuilder(builder);
final OIDCClientMetadataBuilder fromJson = new OIDCClientMetadataBuilder(clientMetadata.toJSONObject());
```

`build()` fails with a [MetadataException](https://github.com/swedenconnect/oidc-support/blob/main/nimbus-oidc-addons/src/main/java/se/swedenconnect/oidc/nimbus/metadata/MetadataException.java) if the Nimbus SDK finds a required parameter missing or a value invalid. For an OpenID Provider, the SDK requires `issuer`, `subject_types_supported`, and one of `jwks`, `jwks_uri`, and `signed_jwks_uri`. Parameters that the SDK does not know are kept as custom parameters of the built object.

<a name="only-the-assigned-values"></a>
### 1.2. Only the Assigned Values

The default value for a parameter that is not set should be determined by the consumer of the metadata, but the Nimbus metadata classes determine some defaults themselves. The Nimbus `OIDCProviderMetadata` writes `request_uri_parameter_supported` even when it was never set, and leaves out `federation_registration_endpoint` unless `client_registration_types_supported` contains `explicit`. Both the OpenID Provider and the Relying Party classes keep boolean parameters as primitive values, so they cannot tell a value that was set from a default, and they leave out most boolean parameters that were set to `false`.

The library has two classes with the same names that extend the Nimbus classes, [OIDCProviderMetadata](https://github.com/swedenconnect/oidc-support/blob/main/nimbus-oidc-addons/src/main/java/se/swedenconnect/oidc/nimbus/metadata/OIDCProviderMetadata.java) and [OIDCClientMetadata](https://github.com/swedenconnect/oidc-support/blob/main/nimbus-oidc-addons/src/main/java/se/swedenconnect/oidc/nimbus/metadata/OIDCClientMetadata.java). They record which boolean parameters were set, through a setter or in the parsed JSON, and write exactly those, `false` included. They also write `federation_registration_endpoint` whenever it is set. The builders build these classes, and their `parse` methods are used for metadata that comes from elsewhere:

```java
final OIDCProviderMetadata metadata = OIDCProviderMetadata.parse(json);
```

The classes also have getters and setters for the parameters that the Nimbus classes lack, which are the parameters of OpenID Federation 1.0, [Section 5.2.2](https://openid.net/specs/openid-federation-1_0.html#section-5.2.2), `organization_identifier` of [OpenID Federation Organization Identifier Metadata Parameter 1.0](https://www.oidc.se/specifications/openid-federation-organization-identifier-1_0.html), for the OpenID Provider, the discovery parameters of [Authentication Request Parameter Extensions for the Swedish OpenID Connect Profile](https://www.oidc.se/specifications/request-parameter-extensions-1_1.html), and, for the Relying Party, the parameters of [OpenID Connect Relying Party Metadata Choices 1.0](https://openid.net/specs/openid-connect-rp-metadata-choices-1_0.html), [Section 2](https://openid.net/specs/openid-connect-rp-metadata-choices-1_0.html#section-2). `organization_name`, `display_name`, and `description` can have values for several languages, for example, `getDisplayName(new LangTag("sv"))` gives `display_name#sv`. A value of the wrong type in parsed metadata gives a `ParseException`.

In the OpenID Provider class, `getPolicyURI()` and `setPolicyURI()` handle `policy_uri` of OpenID Federation 1.0, and not `op_policy_uri` as in the Nimbus class. `op_policy_uri` is handled by `getOpPolicyURI()` and `setOpPolicyURI()`.

The builders also give the parameters as JSON without going through any metadata class:

- `buildMap()` checks the metadata in the same way as `build()`, and gives it as a map that holds exactly the parameters that were assigned. This is the method to use for metadata that is published.

- `toMap()` gives the same map without any checks, for metadata that is not complete, for example, metadata that is merged with other metadata before it is used.

<a name="a-builder-of-another-type"></a>
### 1.3. A Builder of Another Type

The parameter methods are in abstract builders, which the builders above extend:

| Abstract builder | Parameters |
| :--- | :--- |
| [AbstractMetadataBuilder](https://github.com/swedenconnect/oidc-support/blob/main/nimbus-oidc-addons/src/main/java/se/swedenconnect/oidc/nimbus/metadata/AbstractMetadataBuilder.java) | The parameters that apply to the metadata of all entity types, and `parameter(name, value)` |
| [AbstractRelyingPartyMetadataBuilder](https://github.com/swedenconnect/oidc-support/blob/main/nimbus-oidc-addons/src/main/java/se/swedenconnect/oidc/nimbus/metadata/AbstractRelyingPartyMetadataBuilder.java) | The Relying Party parameters |
| [AbstractOpenIdProviderMetadataBuilder](https://github.com/swedenconnect/oidc-support/blob/main/nimbus-oidc-addons/src/main/java/se/swedenconnect/oidc/nimbus/metadata/AbstractOpenIdProviderMetadataBuilder.java) | The OpenID Provider parameters |

An application that needs the metadata as another type of object extends one of them. The abstract builders take two type parameters, the type of the builder itself and the type of the object it builds. A subclass gives its own type as the first one and returns `this` from `self()`, so that every parameter method returns the subclass and chained calls can use its own methods. `build()` creates the object from the parameters, which `toMap()` gives.

```java
public class MyClientMetadataBuilder
    extends AbstractRelyingPartyMetadataBuilder<MyClientMetadataBuilder, MyClientMetadata> {

  @Override
  protected MyClientMetadataBuilder self() {
    return this;
  }

  @Override
  public MyClientMetadata build() {
    return new MyClientMetadata(this.toMap());
  }
}
```

<a name="parameters-from-openid-federation"></a>
## 2. Parameters from OpenID Federation 1.0

Some of the parameters that the builders have methods for are defined by [OpenID Federation 1.0](https://openid.net/specs/openid-federation-1_0.html). They can be used in metadata outside a federation as well, but a peer that does not support OpenID Federation 1.0 may not understand them.

| Parameter | Metadata | Defined in |
| :--- | :--- | :--- |
| `signed_jwks_uri` | All | [Section 5.2.1](https://openid.net/specs/openid-federation-1_0.html#section-5.2.1) |
| `organization_name`, `display_name`, `description`, `keywords`, `information_uri`, and `organization_uri` | All | [Section 5.2.2](https://openid.net/specs/openid-federation-1_0.html#section-5.2.2) |
| `client_registration_types` | Relying Party | [Section 5.1.2](https://openid.net/specs/openid-federation-1_0.html#section-5.1.2) |
| `client_registration_types_supported` and `federation_registration_endpoint` | OpenID Provider | [Section 5.1.3](https://openid.net/specs/openid-federation-1_0.html#section-5.1.3) |

OpenID Federation 1.0 also allows `jwks`, `jwks_uri`, `contacts`, `logo_uri`, and `policy_uri` in the metadata of all entity types, in [Section 5.2.1](https://openid.net/specs/openid-federation-1_0.html#section-5.2.1) and [Section 5.2.2](https://openid.net/specs/openid-federation-1_0.html#section-5.2.2). For a Relying Party, these parameters are also defined by OpenID Connect Dynamic Client Registration 1.0, and `jwks_uri` is defined for an OpenID Provider by OpenID Connect Discovery 1.0.

-----

Copyright &copy; 2026, [Sweden Connect](https://www.swedenconnect.se). Licensed under version 2.0 of the [Apache License](http://www.apache.org/licenses/LICENSE-2.0).
