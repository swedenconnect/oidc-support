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
package se.swedenconnect.oidc.rp;

/**
 * The error codes of {@code oidc-rp-support}, in addition to those of {@link se.swedenconnect.oidc.core.ErrorCodes}.
 *
 * @author Martin Lindström
 */
public final class RpErrorCodes {

  /** The OpenID Provider responded with an error response, for example, {@code access_denied}. */
  public static final String OP_ERROR_RESPONSE = "error.oidc.op-error-response";

  /** The response is not a valid authentication response, for example, a parameter is repeated. */
  public static final String INVALID_AUTHENTICATION_RESPONSE = "error.oidc.invalid-authentication-response";

  /** The response arrived in another response mode than the one requested. */
  public static final String RESPONSE_MODE_MISMATCH = "error.oidc.response-mode-mismatch";

  /** The {@code state} of the response is missing or does not match the saved request. */
  public static final String STATE_MISMATCH = "error.oidc.state-mismatch";

  /** The {@code iss} of the response does not match the issuer of the saved request, RFC 9207. */
  public static final String ISSUER_MISMATCH = "error.oidc.issuer-mismatch";

  /** The response has no {@code iss}, but the OpenID Provider is to send it, RFC 9207. */
  public static final String MISSING_ISSUER = "error.oidc.missing-issuer";

  /** No metadata is found for the OpenID Provider. */
  public static final String UNKNOWN_PROVIDER = "error.oidc.unknown-provider";

  /** The successful authentication response has no authorization code. */
  public static final String MISSING_CODE = "error.oidc.missing-code";

  /**
   * Hidden constructor.
   */
  private RpErrorCodes() {
  }

}
