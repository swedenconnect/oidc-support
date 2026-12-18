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
package se.swedenconnect.oidc.spring.http;

import io.micrometer.common.KeyValue;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.springframework.http.client.ClientHttpRequest;
import org.springframework.http.client.observation.ClientHttpObservationDocumentation;
import org.springframework.http.client.observation.ClientRequestObservationContext;
import org.springframework.http.client.observation.ClientRequestObservationConvention;
import org.springframework.http.client.observation.DefaultClientRequestObservationConvention;
import se.swedenconnect.oidc.http.RequestLabel;

import java.util.function.Function;

/**
 * The observation convention of the {@code RestClient} of a {@link RestClientHttpTransport}, which keeps the number of
 * time series of {@code http.client.requests} bounded.
 * <p>
 * Spring's default convention tags each request with the host of the URL as {@code client.name}, which gives one time
 * series per host, too many when there are many peers. This convention sets {@code client.name} to what the given
 * function gives for the {@link RequestLabel} of the request, and to {@value #CLIENT_NAME} when the function gives
 * {@code null}. The label is read from the request attribute {@value #LABEL_ATTRIBUTE}, which
 * {@link RestClientHttpTransport} sets on every request. A request without it gets {@value #CLIENT_NAME}.
 * </p>
 * <p>
 * The other tags are those of {@link DefaultClientRequestObservationConvention}. An application that wants the host
 * as {@code client.name} gives {@link DefaultClientRequestObservationConvention} to
 * {@link RestClientHttpTransport.Builder#observationConvention(ClientRequestObservationConvention)} instead.
 * </p>
 *
 * @author Martin Lindström
 */
public class HttpRequestObservationConvention extends DefaultClientRequestObservationConvention {

  /** The {@code client.name} of the requests that the function gives no name for. */
  public static final String CLIENT_NAME = "oidc-peer";

  /** The request attribute that holds the {@link RequestLabel} of a request. */
  public static final String LABEL_ATTRIBUTE = "se.swedenconnect.oidc.http.label";

  /** The default name of the observations. */
  private static final String DEFAULT_NAME = "http.client.requests";

  /** Gives the {@code client.name} of a request. */
  private final Function<RequestLabel, @Nullable String> clientName;

  /**
   * Constructor for observations with the default name, {@code http.client.requests}, where every request has
   * {@value #CLIENT_NAME} as {@code client.name}.
   */
  public HttpRequestObservationConvention() {
    this(null, null);
  }

  /**
   * Constructor.
   *
   * @param clientName the function that gives the {@code client.name} of a request from its label, for example, the
   *     peer for some endpoints, and {@code null} for {@value #CLIENT_NAME}, or {@code null} for {@value #CLIENT_NAME}
   *     for all requests
   * @param name the name of the observations, for example, the one an application has configured for its other HTTP
   *     clients, or {@code null} for {@code http.client.requests}
   */
  public HttpRequestObservationConvention(final @Nullable Function<RequestLabel, @Nullable String> clientName,
      final @Nullable String name) {
    super(name != null ? name : DEFAULT_NAME);
    this.clientName = clientName != null ? clientName : label -> null;
  }

  /**
   * Gives {@code client.name}, which is what the function gives for the label of the request, or
   * {@value #CLIENT_NAME}.
   *
   * @param context the observation context
   * @return the key value
   */
  @Override
  protected @NonNull KeyValue clientName(final @NonNull ClientRequestObservationContext context) {
    final ClientHttpRequest request = context.getCarrier();
    String name = null;
    if (request != null && request.getAttributes().get(LABEL_ATTRIBUTE) instanceof final RequestLabel label) {
      name = this.clientName.apply(label);
    }
    return KeyValue.of(ClientHttpObservationDocumentation.LowCardinalityKeyNames.CLIENT_NAME,
        name != null ? name : CLIENT_NAME);
  }
}
