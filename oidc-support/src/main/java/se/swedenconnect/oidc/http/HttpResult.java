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

import org.jspecify.annotations.Nullable;

/**
 * The response of an HTTP request sent by an {@link HttpTransport}.
 *
 * @param status the HTTP status code
 * @param contentType the {@code Content-Type} header, or {@code null} if there is none
 * @param body the response body, or {@code null} if there is none
 * @author Martin Lindström
 */
public record HttpResult(int status, @Nullable String contentType, @Nullable String body) {
}
