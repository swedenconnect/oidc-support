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
package se.swedenconnect.oidc.rp.authn;

import org.jspecify.annotations.NonNull;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * The parameters of an authentication response, as the application received them, and the response mode they
 * arrived in. The application reads the parameters from the query of the redirect URI, from the posted form, or from
 * the fragment, which the browser has to pass on to the application.
 *
 * @author Martin Lindström
 */
public final class AuthenticationResponseParameters {

  /**
   * How the response arrived, OAuth 2.0 Multiple Response Type Encoding Practices, Section 2.1, and OAuth 2.0 Form
   * Post Response Mode.
   */
  public enum ResponseMode {

    /** In the query of the redirect URI. */
    QUERY("query"),

    /** In the fragment of the redirect URI. */
    FRAGMENT("fragment"),

    /** In a form that the browser posts to the redirect URI. */
    FORM_POST("form_post");

    /** The value of the {@code response_mode} parameter. */
    private final String value;

    /**
     * Constructor.
     *
     * @param value the value of the {@code response_mode} parameter
     */
    ResponseMode(final @NonNull String value) {
      this.value = value;
    }

    /**
     * Gives the value of the {@code response_mode} parameter.
     *
     * @return the value
     */
    public @NonNull String getValue() {
      return this.value;
    }
  }

  /** How the response arrived. */
  private final ResponseMode responseMode;

  /** The received parameters, in order. */
  private final Map<String, List<String>> parameters;

  /**
   * Constructor.
   *
   * @param responseMode how the response arrived
   * @param parameters the received parameters
   */
  public AuthenticationResponseParameters(final @NonNull ResponseMode responseMode,
      final @NonNull Map<String, List<String>> parameters) {
    this.responseMode = Objects.requireNonNull(responseMode, "responseMode must not be null");
    final Map<String, List<String>> copy = new LinkedHashMap<>();
    Objects.requireNonNull(parameters, "parameters must not be null")
        .forEach((name, values) -> copy.put(name, List.copyOf(values)));
    this.parameters = Collections.unmodifiableMap(copy);
  }

  /**
   * Gives how the response arrived.
   *
   * @return the response mode
   */
  public @NonNull ResponseMode getResponseMode() {
    return this.responseMode;
  }

  /**
   * Gives the received parameters.
   *
   * @return the parameters, in order, which cannot be modified
   */
  public @NonNull Map<String, List<String>> getParameters() {
    return this.parameters;
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull String toString() {
    return "%s %s".formatted(this.responseMode.getValue(), this.parameters.keySet());
  }

}
