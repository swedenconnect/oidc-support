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

import java.io.IOException;
import java.net.ConnectException;
import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * A transport with prepared responses, which records its requests, for tests.
 *
 * @author Martin Lindström
 */
public class StubTransport implements HttpTransport {

  /** The responses, an {@link HttpResult} or an {@link IOException}, by URL. */
  private final Map<URI, Object> responses = new ConcurrentHashMap<>();

  /** The requests, as "METHOD URL". */
  public final List<String> requests = new CopyOnWriteArrayList<>();

  /** The labels of the requests. */
  public final List<RequestLabel> labels = new CopyOnWriteArrayList<>();

  /**
   * Sets the response for a URL.
   *
   * @param uri the URL
   * @param response an {@link HttpResult} or an {@link IOException}
   */
  public void respond(final URI uri, final Object response) {
    this.responses.put(uri, response);
  }

  /**
   * Sets a successful JSON response for a URL.
   *
   * @param uri the URL
   * @param body the body
   */
  public void respondJson(final URI uri, final String body) {
    this.respond(uri, new HttpResult(200, "application/json", body));
  }

  /**
   * Removes the response for a URL, so that a request to it fails with a connection error.
   *
   * @param uri the URL
   */
  public void remove(final URI uri) {
    this.responses.remove(uri);
  }

  @Override
  public @NonNull HttpResult get(final @NonNull URI uri, final @NonNull RequestLabel label) throws IOException {
    return this.response("GET", uri, label);
  }

  @Override
  public @NonNull HttpResult postForm(final @NonNull URI uri, final @NonNull String encodedForm,
      final @NonNull Map<String, String> headers, final @NonNull RequestLabel label) throws IOException {
    return this.response("POST", uri, label);
  }

  private HttpResult response(final String method, final URI uri, final RequestLabel label) throws IOException {
    this.requests.add(method + " " + uri);
    this.labels.add(label);
    final Object response = this.responses.get(uri);
    if (response instanceof final IOException e) {
      throw e;
    }
    if (response instanceof final HttpResult result) {
      return result;
    }
    throw new ConnectException("Connection refused");
  }

}
