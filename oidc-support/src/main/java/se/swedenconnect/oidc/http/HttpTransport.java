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
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.http.HttpTimeoutException;
import java.util.Map;

/**
 * Sends HTTP requests to peers. An implementation only sends the request and gives the response, whatever its status.
 * Checking the response, logging, and caching are done by {@link RequestExecutor}.
 * <p>
 * The label of a request is given for logging and observation and does not change the request. An implementation may
 * ignore it.
 * </p>
 *
 * @author Martin Lindström
 */
public interface HttpTransport {

  /**
   * Sends a GET request.
   *
   * @param uri the URL, with any query parameters
   * @param label what the request is for
   * @return the response
   * @throws IOException if the request fails. A timeout is told by an {@link HttpTimeoutException} or
   *     {@link SocketTimeoutException}, also as a cause
   */
  @NonNull HttpResult get(final @NonNull URI uri, final @NonNull RequestLabel label) throws IOException;

  /**
   * Sends a POST request with a body of the type {@code application/x-www-form-urlencoded}, and any extra headers. The
   * form is already encoded and is sent as it is.
   *
   * @param uri the URL
   * @param encodedForm the form parameters, encoded as {@code application/x-www-form-urlencoded}
   * @param headers the extra headers, for example, {@code Authorization}, which may be empty
   * @param label what the request is for
   * @return the response
   * @throws IOException if the request fails. A timeout is told by an {@link HttpTimeoutException} or
   *     {@link SocketTimeoutException}, also as a cause
   */
  @NonNull HttpResult postForm(final @NonNull URI uri, final @NonNull String encodedForm,
      final @NonNull Map<String, String> headers, final @NonNull RequestLabel label) throws IOException;

}
