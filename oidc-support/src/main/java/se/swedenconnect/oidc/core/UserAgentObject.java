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
package se.swedenconnect.oidc.core;

import com.nimbusds.oauth2.sdk.util.URLUtils;
import org.jspecify.annotations.NonNull;

import java.net.URI;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * A message that is sent through the user's browser, for example, an authentication request. With {@code GET}, the
 * application redirects the browser to {@link #toRedirectUri()}. With {@code POST}, the application gives the browser
 * a form that is posted to {@link #getUri()}, with the parameters as form fields.
 *
 * @author Martin Lindström
 */
public final class UserAgentObject {

  /**
   * How the browser sends the message.
   */
  public enum Method {

    /** A redirect, with the parameters in the query. */
    GET,

    /** A form that is posted, with the parameters as form fields. */
    POST
  }

  /** How the browser sends the message. */
  private final Method method;

  /** The URI the message is sent to. */
  private final URI uri;

  /** The parameters, in order. */
  private final Map<String, List<String>> parameters;

  /**
   * Constructor.
   *
   * @param method how the browser sends the message
   * @param uri the URI the message is sent to, which may have a query of its own but no fragment
   * @param parameters the parameters
   * @throws IllegalArgumentException if the URI has a fragment
   */
  public UserAgentObject(final @NonNull Method method, final @NonNull URI uri,
      final @NonNull Map<String, List<String>> parameters) throws IllegalArgumentException {
    this.method = Objects.requireNonNull(method, "method must not be null");
    this.uri = Objects.requireNonNull(uri, "uri must not be null");
    if (uri.getRawFragment() != null) {
      throw new IllegalArgumentException("%s must not have a fragment".formatted(uri));
    }
    final Map<String, List<String>> copy = new LinkedHashMap<>();
    Objects.requireNonNull(parameters, "parameters must not be null")
        .forEach((name, values) -> copy.put(name, List.copyOf(values)));
    this.parameters = Collections.unmodifiableMap(copy);
  }

  /**
   * Gives how the browser sends the message.
   *
   * @return the method
   */
  public @NonNull Method getMethod() {
    return this.method;
  }

  /**
   * Gives the URI the message is sent to, which is the action of the form for {@code POST}.
   *
   * @return the URI
   */
  public @NonNull URI getUri() {
    return this.uri;
  }

  /**
   * Gives the parameters, which are the form fields for {@code POST}.
   *
   * @return the parameters, in order, which cannot be modified
   */
  public @NonNull Map<String, List<String>> getParameters() {
    return this.parameters;
  }

  /**
   * Gives the URI that the browser is redirected to for {@code GET}, which is the URI with the parameters added to its
   * query.
   *
   * @return the redirect URI
   * @throws IllegalStateException if the method is {@code POST}
   */
  public @NonNull URI toRedirectUri() throws IllegalStateException {
    if (this.method != Method.GET) {
      throw new IllegalStateException("A message sent with POST has no redirect URI");
    }
    if (this.parameters.isEmpty()) {
      return this.uri;
    }
    final String query = URLUtils.serializeParameters(this.parameters);
    final String base = this.uri.toString();
    return URI.create(base + (this.uri.getRawQuery() != null ? "&" : "?") + query);
  }

  /** {@inheritDoc} */
  @Override
  public @NonNull String toString() {
    return "%s %s %s".formatted(this.method, this.uri, this.parameters.keySet());
  }

}
