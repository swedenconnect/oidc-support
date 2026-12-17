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
package se.swedenconnect.oidc.nimbus.metadata;

import com.nimbusds.langtag.LangTag;
import com.nimbusds.langtag.LangTagException;
import com.nimbusds.oauth2.sdk.ParseException;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Typed access to metadata parameters that the Nimbus SDK keeps as custom parameters.
 *
 * @author Martin Lindström
 */
final class CustomParameters {

  /**
   * Gives a string parameter.
   *
   * @param parameters the custom parameters
   * @param name the parameter name
   * @return the value, or {@code null}
   */
  static @Nullable String getString(final @NonNull Map<String, Object> parameters, final @NonNull String name) {
    return parameters.get(name) instanceof final String s ? s : null;
  }

  /**
   * Gives a string parameter for a language.
   *
   * @param parameters the custom parameters
   * @param name the parameter name
   * @param languageTag the language tag, or {@code null} for the value without language
   * @return the value, or {@code null}
   */
  static @Nullable String getString(
      final @NonNull Map<String, Object> parameters, final @NonNull String name, final @Nullable LangTag languageTag) {
    return getString(parameters, withLanguage(name, languageTag));
  }

  /**
   * Gives all values of a string parameter, with the language tag as key. The value without language has the key
   * {@code null}.
   *
   * @param parameters the custom parameters
   * @param name the parameter name
   * @return the values, which may be empty
   */
  static @NonNull Map<@Nullable LangTag, @NonNull String> getStringEntries(
      final @NonNull Map<String, Object> parameters, final @NonNull String name) {
    final Map<@Nullable LangTag, @NonNull String> entries = new LinkedHashMap<>();
    parameters.forEach((key, value) -> {
      if (value instanceof final String s) {
        if (key.equals(name)) {
          entries.put(null, s);
        }
        else if (key.startsWith(name + "#")) {
          try {
            final LangTag languageTag = LangTag.parse(key.substring(name.length() + 1));
            if (languageTag != null) {
              entries.put(languageTag, s);
            }
          }
          catch (final LangTagException e) {
            // Rejected by checkString() when the metadata is parsed
          }
        }
      }
    });
    return entries;
  }

  /**
   * Gives a URI parameter.
   *
   * @param parameters the custom parameters
   * @param name the parameter name
   * @return the value, or {@code null}
   * @throws IllegalArgumentException if the value is not a valid URI
   */
  static @Nullable URI getURI(final @NonNull Map<String, Object> parameters, final @NonNull String name) {
    final String value = getString(parameters, name);
    return value != null ? URI.create(value) : null;
  }

  /**
   * Gives a parameter that is a list of strings.
   *
   * @param parameters the custom parameters
   * @param name the parameter name
   * @return a copy of the value, or {@code null}
   */
  static @Nullable List<@NonNull String> getStringList(
      final @NonNull Map<String, Object> parameters, final @NonNull String name) {
    if (parameters.get(name) instanceof final List<?> list) {
      return new ArrayList<>(list.stream().map(String::valueOf).toList());
    }
    return null;
  }

  /**
   * Gives a boolean parameter.
   *
   * @param parameters the custom parameters
   * @param name the parameter name
   * @return the value, or {@code null}
   */
  static @Nullable Boolean getBoolean(final @NonNull Map<String, Object> parameters, final @NonNull String name) {
    return parameters.get(name) instanceof final Boolean b ? b : null;
  }

  /**
   * Sets a parameter. A {@code null} value removes it.
   *
   * @param parameters the custom parameters
   * @param name the parameter name
   * @param value the value
   */
  static void set(
      final @NonNull Map<String, Object> parameters, final @NonNull String name, final @Nullable Object value) {
    if (value == null) {
      parameters.remove(name);
    }
    else {
      parameters.put(name, value);
    }
  }

  /**
   * Sets a string parameter for a language. A {@code null} value removes it.
   *
   * @param parameters the custom parameters
   * @param name the parameter name
   * @param value the value
   * @param languageTag the language tag, or {@code null} for the value without language
   */
  static void set(final @NonNull Map<String, Object> parameters, final @NonNull String name,
      final @Nullable String value, final @Nullable LangTag languageTag) {
    set(parameters, withLanguage(name, languageTag), value);
  }

  /**
   * Sets a URI parameter. A {@code null} value removes it.
   *
   * @param parameters the custom parameters
   * @param name the parameter name
   * @param value the value
   */
  static void setURI(
      final @NonNull Map<String, Object> parameters, final @NonNull String name, final @Nullable URI value) {
    set(parameters, name, value != null ? value.toString() : null);
  }

  /**
   * Sets a parameter that is a list of strings. A {@code null} value removes it.
   *
   * @param parameters the custom parameters
   * @param name the parameter name
   * @param value the value
   */
  static void setStringList(
      final @NonNull Map<String, Object> parameters, final @NonNull String name,
      final @Nullable List<@NonNull String> value) {
    set(parameters, name, value != null ? new ArrayList<>(value) : null);
  }

  /**
   * Checks that a string parameter, and its values for a language, are strings with valid language tags.
   *
   * @param parameters the custom parameters
   * @param name the parameter name
   * @throws ParseException if a value is not a string, or a language tag is invalid
   */
  static void checkString(final @NonNull Map<String, Object> parameters, final @NonNull String name)
      throws ParseException {
    for (final Map.Entry<String, Object> entry : parameters.entrySet()) {
      final String key = entry.getKey();
      if (key.equals(name) || key.startsWith(name + "#")) {
        if (!(entry.getValue() instanceof String)) {
          throw new ParseException("The " + key + " parameter must be a string");
        }
        if (!key.equals(name)) {
          try {
            // An empty language tag gives null
            if (LangTag.parse(key.substring(name.length() + 1)) == null) {
              throw new ParseException("Missing language tag in the " + key + " parameter");
            }
          }
          catch (final LangTagException e) {
            throw new ParseException("Invalid language tag in the " + key + " parameter", e);
          }
        }
      }
    }
  }

  /**
   * Checks that a URI parameter, if present, is a valid URI.
   *
   * @param parameters the custom parameters
   * @param name the parameter name
   * @throws ParseException if the value is not a string holding a valid URI
   */
  static void checkURI(final @NonNull Map<String, Object> parameters, final @NonNull String name)
      throws ParseException {
    final Object value = parameters.get(name);
    if (value == null) {
      return;
    }
    if (!(value instanceof final String s)) {
      throw new ParseException("The " + name + " parameter must be a string");
    }
    try {
      new URI(s);
    }
    catch (final URISyntaxException e) {
      throw new ParseException("The " + name + " parameter must be a URI", e);
    }
  }

  /**
   * Checks that a parameter, if present, is a list of strings.
   *
   * @param parameters the custom parameters
   * @param name the parameter name
   * @throws ParseException if the value is not a list of strings
   */
  static void checkStringList(final @NonNull Map<String, Object> parameters, final @NonNull String name)
      throws ParseException {
    final Object value = parameters.get(name);
    if (value != null && !(value instanceof final List<?> list && list.stream().allMatch(String.class::isInstance))) {
      throw new ParseException("The " + name + " parameter must be a list of strings");
    }
  }

  /**
   * Checks that a parameter, if present, is a boolean.
   *
   * @param parameters the custom parameters
   * @param name the parameter name
   * @throws ParseException if the value is not a boolean
   */
  static void checkBoolean(final @NonNull Map<String, Object> parameters, final @NonNull String name)
      throws ParseException {
    final Object value = parameters.get(name);
    if (value != null && !(value instanceof Boolean)) {
      throw new ParseException("The " + name + " parameter must be a boolean");
    }
  }

  /**
   * Gives the parameter name for a language.
   *
   * @param name the parameter name
   * @param languageTag the language tag, or {@code null}
   * @return the name
   */
  private static @NonNull String withLanguage(final @NonNull String name, final @Nullable LangTag languageTag) {
    return languageTag != null ? name + "#" + languageTag : name;
  }

  // Hidden
  private CustomParameters() {
  }

}
