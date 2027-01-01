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

import org.junit.jupiter.api.Test;
import se.swedenconnect.oidc.core.ErrorCodes;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Test cases for {@link FetchError} and {@link FetchException}.
 *
 * @author Martin Lindström
 */
class FetchErrorTest {

  @Test
  void factories() {
    assertThat(FetchError.httpStatus(404, "Not found"))
        .isEqualTo(new FetchError(FetchError.Type.HTTP_STATUS, 404, null, "Not found"));
    assertThat(FetchError.timeout("t").type()).isEqualTo(FetchError.Type.TIMEOUT);
    assertThat(FetchError.connectionError("c").type()).isEqualTo(FetchError.Type.CONNECTION_ERROR);
    assertThat(FetchError.invalidResponse("i").type()).isEqualTo(FetchError.Type.INVALID_RESPONSE);
    assertThat(FetchError.noEndpoint("n").type()).isEqualTo(FetchError.Type.NO_ENDPOINT);
    assertThat(FetchError.authenticationRequired("a").type()).isEqualTo(FetchError.Type.AUTHENTICATION_REQUIRED);
    assertThat(FetchError.httpStatus(400, "invalid_request", "m").errorCode()).isEqualTo("invalid_request");
    assertThat(FetchError.timeout("t").httpStatus()).isNull();
  }

  @Test
  void errorCodes() {
    assertThat(FetchError.Type.HTTP_STATUS.getErrorCode()).isEqualTo(ErrorCodes.FETCH_HTTP_STATUS);
    assertThat(FetchError.Type.TIMEOUT.getErrorCode()).isEqualTo(ErrorCodes.FETCH_TIMEOUT);
    assertThat(FetchError.Type.CONNECTION_ERROR.getErrorCode()).isEqualTo(ErrorCodes.FETCH_CONNECTION_ERROR);
    assertThat(FetchError.Type.INVALID_RESPONSE.getErrorCode()).isEqualTo(ErrorCodes.FETCH_INVALID_RESPONSE);
    assertThat(FetchError.Type.NO_ENDPOINT.getErrorCode()).isEqualTo(ErrorCodes.FETCH_NO_ENDPOINT);
    assertThat(FetchError.Type.AUTHENTICATION_REQUIRED.getErrorCode())
        .isEqualTo(ErrorCodes.FETCH_AUTHENTICATION_REQUIRED);
    assertThat(new FetchException(FetchError.timeout("t")).getErrorCode()).isEqualTo(ErrorCodes.FETCH_TIMEOUT);
  }

  @Test
  void httpStatusRequired() {
    assertThatThrownBy(() -> new FetchError(FetchError.Type.HTTP_STATUS, null, null, "x"))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void toStringForLogging() {
    assertThat(FetchError.httpStatus(503, "Unavailable").toString()).isEqualTo("HTTP_STATUS (503): Unavailable");
    assertThat(FetchError.timeout("Read timed out").toString()).isEqualTo("TIMEOUT: Read timed out");
  }

  @Test
  void exceptionCarriesError() throws Exception {
    final FetchError error = FetchError.httpStatus(500, "Server error");
    final RuntimeException cause = new RuntimeException("cause");
    final FetchException e = new FetchException(error, cause);
    assertThat(e.getError()).isEqualTo(error);
    assertThat(e.getMessage()).isEqualTo("HTTP_STATUS (500): Server error");
    assertThat(e.getCause()).isSameAs(cause);
    assertThat(new FetchException(error).getCause()).isNull();

    final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (final ObjectOutputStream out = new ObjectOutputStream(bytes)) {
      out.writeObject(e);
    }
    try (final ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(bytes.toByteArray()))) {
      final FetchException read = (FetchException) in.readObject();
      assertThat(read.getError()).isEqualTo(error);
      assertThat(read.getErrorCode()).isEqualTo(ErrorCodes.FETCH_HTTP_STATUS);
    }
  }

}
