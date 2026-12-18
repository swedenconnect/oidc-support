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

import com.sun.net.httpserver.HttpServer;
import io.micrometer.core.instrument.Timer;
import io.micrometer.core.instrument.observation.DefaultMeterObservationHandler;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import io.micrometer.observation.ObservationRegistry;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.boot.http.client.ClientHttpRequestFactoryBuilder;
import org.springframework.http.client.observation.DefaultClientRequestObservationConvention;
import org.springframework.web.client.RestClient;
import se.swedenconnect.oidc.http.RequestLabel;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Test cases for {@link HttpRequestObservationConvention}, with {@link RestClientHttpTransport} built
 * from a {@link RestClient.Builder} that records observations, against a local HTTP server.
 *
 * @author Martin Lindström
 */
class HttpRequestObservationConventionTest {

  private static final String METER = "http.client.requests";

  private static final String OP = "https://op.example.com";

  private static final String RP = "https://rp.example.com";

  private HttpServer server;

  private SimpleMeterRegistry meters;

  private ObservationRegistry observations;

  static Stream<Arguments> libraries() {
    return Stream.of(
        Arguments.of("jdk", ClientHttpRequestFactoryBuilder.jdk()),
        Arguments.of("apache", ClientHttpRequestFactoryBuilder.httpComponents()));
  }

  @BeforeEach
  void setUp() throws IOException {
    this.server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    this.server.createContext("/", exchange -> {
      exchange.getRequestBody().readAllBytes();
      final byte[] body = "a.b.c".getBytes(StandardCharsets.UTF_8);
      exchange.sendResponseHeaders(200, body.length);
      exchange.getResponseBody().write(body);
      exchange.close();
    });
    this.server.start();
    this.meters = new SimpleMeterRegistry();
    this.observations = ObservationRegistry.create();
    this.observations.observationConfig()
        .observationHandler(DefaultMeterObservationHandler.builder(this.meters).build());
  }

  @AfterEach
  void tearDown() {
    this.server.stop(0);
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("libraries")
  void requestsHaveTheFixedNameByDefault(final String name, final ClientHttpRequestFactoryBuilder<?> library)
      throws Exception {
    final RestClientHttpTransport transport = RestClientHttpTransport.builder()
        .requestFactoryBuilder(library)
        .restClientBuilder(RestClient.builder().observationRegistry(this.observations))
        .build();

    transport.get(this.uri("/jwks"), new RequestLabel("jwks_uri", OP));
    transport.postForm(this.uri("/token"), "grant_type=x", Map.of(), new RequestLabel("token", OP));

    assertThat(this.count(HttpRequestObservationConvention.CLIENT_NAME)).isEqualTo(2);
    assertThat(this.meters.get(METER).timers())
        .noneMatch(timer -> "127.0.0.1".equals(timer.getId().getTag("client.name")));
  }

  @Test
  void clientNameOfTheBuilderIsUsed() throws Exception {
    final RestClientHttpTransport transport = RestClientHttpTransport.builder()
        .restClientBuilder(RestClient.builder().observationRegistry(this.observations))
        .clientName(label -> "jwks_uri".equals(label.endpoint()) ? label.peer() : null)
        .build();

    transport.get(this.uri("/jwks"), new RequestLabel("jwks_uri", OP));
    transport.get(this.uri("/jwks"), new RequestLabel("jwks_uri", RP));
    transport.get(this.uri("/discovery"), new RequestLabel("discovery", OP));
    transport.get(this.uri("/jwks"), new RequestLabel("jwks_uri", null));

    assertThat(this.count(OP)).isEqualTo(1);
    assertThat(this.count(RP)).isEqualTo(1);
    assertThat(this.count(HttpRequestObservationConvention.CLIENT_NAME)).isEqualTo(2);
  }

  @Test
  void nameOfTheObservations() {
    final RestClient restClient = RestClient.builder()
        .observationRegistry(this.observations)
        .observationConvention(new HttpRequestObservationConvention(null, "peer.requests"))
        .build();

    restClient.get().uri(this.uri("/discovery")).retrieve().toBodilessEntity();

    assertThat(this.meters.get("peer.requests").timer().count()).isEqualTo(1);
  }

  @Test
  void conventionOfTheBuilderReplacesTheDefaultConvention() throws Exception {
    final RestClientHttpTransport transport = RestClientHttpTransport.builder()
        .restClientBuilder(RestClient.builder().observationRegistry(this.observations))
        .observationConvention(new DefaultClientRequestObservationConvention())
        .build();

    transport.get(this.uri("/jwks"), new RequestLabel("jwks_uri", OP));

    assertThat(this.count("127.0.0.1")).isEqualTo(1);
  }

  @Test
  void requestWithoutLabelGetsTheFixedName() {
    final RestClient restClient = RestClient.builder()
        .observationRegistry(this.observations)
        .observationConvention(new HttpRequestObservationConvention())
        .build();

    restClient.get().uri(this.uri("/ec")).retrieve().toBodilessEntity();

    assertThat(this.count(HttpRequestObservationConvention.CLIENT_NAME)).isEqualTo(1);
  }

  @Test
  void givenBuilderIsNotChanged() {
    final RestClient.Builder given = RestClient.builder().observationRegistry(this.observations);
    RestClientHttpTransport.builder().restClientBuilder(given).build();

    given.build().get().uri(this.uri("/ec")).retrieve().toBodilessEntity();

    assertThat(this.count("127.0.0.1")).isEqualTo(1);
  }

  private long count(final String clientName) {
    return this.meters.get(METER).tag("client.name", clientName).timers().stream()
        .mapToLong(Timer::count)
        .sum();
  }

  private URI uri(final String path) {
    return URI.create("http://127.0.0.1:%d%s".formatted(this.server.getAddress().getPort(), path));
  }

}
