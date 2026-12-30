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

import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link UserAgentObject}.
 *
 * @author Martin Lindström
 */
class UserAgentObjectTest {

  private static final URI ENDPOINT = URI.create("https://op.example.com/authorize");

  @Test
  void redirectUri() {
    final Map<String, List<String>> parameters = new LinkedHashMap<>();
    parameters.put("b", List.of("1 2"));
    parameters.put("a", List.of("x&y"));
    final UserAgentObject object = new UserAgentObject(UserAgentObject.Method.GET, ENDPOINT, parameters);
    assertThat(object.toRedirectUri()).isEqualTo(URI.create("https://op.example.com/authorize?b=1+2&a=x%26y"));
    assertThat(object.getParameters().keySet()).containsExactly("b", "a");

    // A query of the endpoint is kept
    assertThat(new UserAgentObject(UserAgentObject.Method.GET, URI.create(ENDPOINT + "?tenant=t"),
        Map.of("a", List.of("1"))).toRedirectUri())
        .isEqualTo(URI.create("https://op.example.com/authorize?tenant=t&a=1"));
    assertThat(new UserAgentObject(UserAgentObject.Method.GET, ENDPOINT, Map.of()).toRedirectUri())
        .isEqualTo(ENDPOINT);
  }

  @Test
  void post() {
    final UserAgentObject object = new UserAgentObject(UserAgentObject.Method.POST, ENDPOINT,
        Map.of("a", List.of("1")));
    assertThat(object.getMethod()).isEqualTo(UserAgentObject.Method.POST);
    assertThat(object.getUri()).isEqualTo(ENDPOINT);
    assertThat(object.getParameters()).containsEntry("a", List.of("1"));
    assertThat(object.toString()).contains("POST");
    assertThatThrownBy(object::toRedirectUri).isInstanceOf(IllegalStateException.class);
  }

  @Test
  @SuppressWarnings("DataFlowIssue") // The test checks that the parameters cannot be modified
  void parametersAreCopied() {
    final List<String> values = new ArrayList<>(List.of("1"));
    final Map<String, List<String>> parameters = new LinkedHashMap<>();
    parameters.put("a", values);
    final UserAgentObject object = new UserAgentObject(UserAgentObject.Method.GET, ENDPOINT, parameters);
    values.add("2");
    parameters.put("b", List.of("3"));
    assertThat(object.getParameters()).containsOnlyKeys("a");
    assertThat(object.getParameters().get("a")).containsExactly("1");
    assertThatThrownBy(() -> object.getParameters().put("c", List.of())).isInstanceOf(
        UnsupportedOperationException.class);
  }

  @Test
  void fragmentIsRejected() {
    assertThatThrownBy(() -> new UserAgentObject(UserAgentObject.Method.GET, URI.create(ENDPOINT + "#f"), Map.of()))
        .isInstanceOf(IllegalArgumentException.class);
  }

}
