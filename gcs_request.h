#pragma once

#include "httprequest.h"
#include <charconv>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

namespace gcs {
inline constexpr char Host[] = "storage.googleapis.com";
inline constexpr std::size_t MaxMediaBytes = 16 * 1024 * 1024;
inline constexpr std::size_t MaxTokenBytes = 16 * 1024;

namespace detail {
inline constexpr char MetadataFields[] = "fields=generation%2Csize%2Ccrc32c";

inline std::string Bucket(std::string_view name) {
    constexpr std::string_view allowed = "abcdefghijklmnopqrstuvwxyz0123456789-_.";
    constexpr std::string_view punctuation = "-_.";
    if (name.size() < 3 || name.size() > 222 ||
        name.find_first_not_of(allowed) != name.npos ||
        punctuation.find(name.front()) != name.npos ||
        punctuation.find(name.back()) != name.npos) {
        throw std::invalid_argument("Invalid bucket name");
    }
    for (auto part = name; !part.empty();) {
        auto dot = part.find('.');
        if (dot == 0 || part.substr(0, dot).size() > 63) {
            throw std::invalid_argument("Invalid bucket component");
        }
        if (dot == part.npos) break;
        part.remove_prefix(dot + 1);
    }
    return std::string(name);
}

// One raw UTF-8 name is one path component or query value. Escape '%' too.
inline std::string Object(std::string_view name) {
    if (name.empty() || name.size() > 1024 || name == "." || name == ".." ||
        name.starts_with(".well-known/acme-challenge/")) {
        throw std::invalid_argument("Invalid object name");
    }
    constexpr char hex[] = "0123456789ABCDEF";
    std::string encoded;
    for (unsigned char c : name) {
        if (c < 0x20 || c == 0x7f) {
            throw std::invalid_argument("Unsupported object name");
        }
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~') {
            encoded += static_cast<char>(c);
        } else {
            encoded += '%';
            encoded += hex[c >> 4];
            encoded += hex[c & 15];
        }
    }
    return encoded;
}

inline std::string Bearer(std::string_view token) {
    constexpr std::string_view alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~+/";
    auto padding = token.find_first_not_of(alphabet);
    if (token.empty() || token.size() > MaxTokenBytes || padding == 0 ||
        (padding != token.npos && token.find_first_not_of('=', padding) != token.npos)) {
        throw std::invalid_argument("Invalid bearer token");
    }
    return "Bearer " + std::string(token);
}

inline std::string Generation(std::string_view value) {
    if (!value.empty()) {
        std::int64_t number = 0;
        const auto end = value.data() + value.size();
        const auto result = std::from_chars(value.data(), end, number);
        if (result.ec == std::errc{} && result.ptr == end && number >= 0 &&
            std::to_string(number) == value) {
            return std::string(value);
        }
    }
    throw std::invalid_argument("Expected a canonical nonnegative generation");
}

inline std::string PositiveGeneration(std::string_view value) {
    auto checked = Generation(value);
    if (checked == "0") {
        throw std::invalid_argument("Expected a live generation");
    }
    return checked;
}

inline std::string Get(std::string_view bucket, std::string_view object,
                       std::string_view token, const std::string &query) {
    httprequest request;
    request.AddHeader("Authorization", Bearer(token));
    return request.ToString(Host, "/storage/v1/b/" + Bucket(bucket) +
                                  "/o/" + Object(object) + "?" + query);
}
} // namespace detail

// The returned wire bytes contain the bearer credential, for verified HTTPS only.
inline std::string GetMetadata(std::string_view bucket, std::string_view object,
                               std::string_view token) {
    return detail::Get(bucket, object, token, detail::MetadataFields);
}

inline std::string GetMedia(std::string_view bucket, std::string_view object,
                            std::string_view token,
                            std::optional<std::string_view> generation = std::nullopt) {
    std::string query = "alt=media";
    if (generation) {
        query += "&ifGenerationMatch=" + detail::PositiveGeneration(*generation);
    }
    return detail::Get(bucket, object, token, query);
}

// Returns HTTP 304 Not Modified when the live generation still matches known_generation.
inline std::string GetMediaIfNotGeneration(std::string_view bucket,
                                           std::string_view object,
                                           std::string_view token,
                                           std::string_view known_generation) {
    std::string query = "alt=media&ifGenerationNotMatch=" +
                        detail::PositiveGeneration(known_generation);
    return detail::Get(bucket, object, token, query);
}

// Generation "0" creates only. A positive generation replaces exactly that version.
inline std::string PutMedia(std::string_view bucket, std::string_view object,
                            std::string_view token, std::string_view generation,
                            std::string data) {
    if (data.size() > MaxMediaBytes) {
        throw std::length_error("Media exceeds the single-request limit");
    }
    httprequest request;
    request.method = "POST";
    request.body = std::move(data);
    request.AddHeader("Authorization", detail::Bearer(token));
    request.AddHeader("Content-Type", "application/octet-stream");
    request.AddHeader("Content-Length", std::to_string(request.body.size()));
    return request.ToString(Host, "/upload/storage/v1/b/" + detail::Bucket(bucket) +
        "/o?uploadType=media&name=" + detail::Object(object) +
        "&ifGenerationMatch=" + detail::Generation(generation) +
        "&" + detail::MetadataFields);
}

// Deletes only the exact positive live generation so unguarded deletes are impossible.
inline std::string DeleteObject(std::string_view bucket, std::string_view object,
                                std::string_view token, std::string_view generation) {
    httprequest request;
    request.method = "DELETE";
    request.AddHeader("Authorization", detail::Bearer(token));
    return request.ToString(Host, "/storage/v1/b/" + detail::Bucket(bucket) +
        "/o/" + detail::Object(object) +
        "?ifGenerationMatch=" + detail::PositiveGeneration(generation));
}
} // namespace gcs
