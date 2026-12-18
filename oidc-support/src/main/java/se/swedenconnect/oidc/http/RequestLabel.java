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
package se.swedenconnect.oidc.http;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.Objects;

/**
 * Tells what a request to a peer is for, for logging, for the {@link FetchListener}, and for the observation of HTTP
 * requests. It is not part of the request itself.
 *
 * @param endpoint the endpoint that is called, for example, {@code jwks_uri}
 * @param peer the peer that publishes the endpoint, for example, the issuer of an OpenID Provider, or {@code null} if
 *     it is not known
 * @author Martin Lindström
 */
public record RequestLabel(@NonNull String endpoint, @Nullable String peer) {

  /**
   * Constructor.
   *
   * @param endpoint the endpoint that is called
   * @param peer the peer that publishes the endpoint, or {@code null} if it is not known
   */
  public RequestLabel {
    Objects.requireNonNull(endpoint, "endpoint must not be null");
  }

  /**
   * Gives the label for logging, for example, {@code jwks_uri of https://op.example.com}.
   */
  @Override
  public @NonNull String toString() {
    return this.peer != null ? "%s of %s".formatted(this.endpoint, this.peer) : this.endpoint;
  }

}
