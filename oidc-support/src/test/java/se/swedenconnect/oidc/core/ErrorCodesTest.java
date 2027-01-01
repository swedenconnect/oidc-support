/*
 * Copyright 2027 Sweden Connect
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
import se.swedenconnect.oidc.http.FetchError;
import se.swedenconnect.oidc.http.FetchException;
import se.swedenconnect.oidc.keys.KeySelectionException;
import se.swedenconnect.oidc.nimbus.metadata.MetadataException;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Test cases for {@link ErrorCodes}.
 *
 * @author Martin Lindström
 */
class ErrorCodesTest {

  @Test
  void codeOfException() {
    assertThat(ErrorCodes.of(new FetchException(FetchError.noEndpoint("n")))).isEqualTo(ErrorCodes.FETCH_NO_ENDPOINT);
    assertThat(ErrorCodes.of(new KeySelectionException("k"))).isEqualTo(ErrorCodes.KEY_SELECTION_FAILED);
    assertThat(ErrorCodes.of(new MetadataException("m"))).isEqualTo(ErrorCodes.INVALID_METADATA);
    assertThat(ErrorCodes.of(new IllegalStateException("i"))).isEqualTo(ErrorCodes.GENERAL);
    assertThat(ErrorCodes.of(null)).isEqualTo(ErrorCodes.GENERAL);
  }

}
