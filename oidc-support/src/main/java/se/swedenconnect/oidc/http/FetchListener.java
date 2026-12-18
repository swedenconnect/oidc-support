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
import org.jspecify.annotations.Nullable;

import java.net.URI;
import java.time.Duration;
import java.time.Instant;

/**
 * A listener for the requests to peers and for the cache stores, for example, to publish events or record metrics.
 * <p>
 * A {@link RequestExecutor} calls {@link #onCall(RequestLabel, URI, FetchError, Duration)} and
 * {@link #onStaleValueUsed(RequestLabel, URI, FetchError, Instant)}. A cache store that is given the listener calls
 * {@link #onStoreFull(int)} or {@link #onEntryUnreadable(String, String)}.
 * </p>
 * <p>
 * All methods do nothing by default, so an implementation overrides only the methods it needs. The methods are called
 * in the thread that makes the request or uses the store, and a slow listener delays it. An exception thrown by a
 * method is logged and stops neither the request nor the store.
 * </p>
 *
 * @author Martin Lindström
 */
public interface FetchListener {

  /** A listener that does nothing. */
  FetchListener NONE = new FetchListener() {
  };

  /**
   * Called after every request sent to a peer, with its outcome. A request that is not sent because the endpoint
   * requires client authentication that the client cannot give ({@link FetchError.Type#AUTHENTICATION_REQUIRED}) is
   * not reported.
   *
   * @param label what the request was for
   * @param uri the URL that was called
   * @param error what went wrong, or {@code null} if the request succeeded
   * @param duration how long the request took
   */
  default void onCall(final @NonNull RequestLabel label, final @NonNull URI uri, final @Nullable FetchError error,
      final @NonNull Duration duration) {
  }

  /**
   * Called when a fetch or a refresh failed, and a cached value was given instead.
   *
   * @param label what the request was for
   * @param uri the URL that was called
   * @param error what went wrong
   * @param lastFetched when the cached value was fetched, or {@code null} if it is not known
   */
  default void onStaleValueUsed(final @NonNull RequestLabel label, final @NonNull URI uri,
      final @NonNull FetchError error, final @Nullable Instant lastFetched) {
  }

  /**
   * Called when an in-memory cache store becomes full and drops an entry that has not expired to make room for a new
   * one. It is called again only after the store has had room in between.
   *
   * @param maxEntries the maximum number of entries of the store
   */
  default void onStoreFull(final int maxEntries) {
  }

  /**
   * Called when a cache store finds an entry it cannot read, for example, one written in an older format, and removes
   * it.
   *
   * @param key the key of the entry
   * @param reason why the entry cannot be read
   */
  default void onEntryUnreadable(final @NonNull String key, final @NonNull String reason) {
  }

}
