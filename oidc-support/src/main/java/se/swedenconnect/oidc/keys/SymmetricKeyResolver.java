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
package se.swedenconnect.oidc.keys;

import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

/**
 * Gives {@link ApplicationKeys} the symmetric key that the application has in common with a peer, for the {@code HS}
 * signing algorithms, {@code dir}, and the {@code A*KW} encryption algorithms. An OpenID Provider typically looks the
 * key up among its client registrations and a Relying Party in its configuration.
 * <p>
 * A symmetric key belongs to one client registration at one OpenID Provider. It is identified by two values, which
 * are the same registration seen from each side:
 * </p>
 * <table>
 * <caption>The identifiers of a symmetric key</caption>
 * <tr><th>Side</th><th>{@code applicationId}</th><th>{@code peerId}</th></tr>
 * <tr><td>OpenID Provider</td><td>its issuer</td><td>the client's {@code client_id}</td></tr>
 * <tr><td>Relying Party</td><td>its {@code client_id} at the OpenID Provider</td><td>the OpenID Provider's issuer</td>
 * </tr>
 * </table>
 * <p>
 * The resolver is called at most once for each operation of {@link ApplicationKeys}, and only when a symmetric
 * algorithm is possible. An exception thrown by the resolver is passed on to the caller of {@link ApplicationKeys}.
 * </p>
 *
 * @author Martin Lindström
 */
@FunctionalInterface
public interface SymmetricKeyResolver {

  /**
   * Gives the symmetric key for a client registration.
   *
   * @param applicationId the application's identifier, the issuer on an OpenID Provider and the {@code client_id} on
   *     a Relying Party
   * @param peerId the peer's identifier, the client's {@code client_id} on an OpenID Provider, and the OpenID
   *     Provider's issuer on a Relying Party
   * @return the symmetric key, or {@code null} if there is none for the registration
   */
  @Nullable SymmetricKey resolve(final @NonNull String applicationId, final @NonNull String peerId);

}
