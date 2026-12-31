#include "gcs_request.h"
#include <iostream>
#include <stdexcept>
#include <string>

namespace {
template <class Function>
void MustReject(Function action) {
    try {
        action();
    } catch (const std::invalid_argument &) {
        return;
    }
    throw std::runtime_error("Expected invalid request to be rejected");
}

void CheckFraming() {
    // Reproduction: the two-argument constructor stored the old length after an edit.
    httprequest edited("application/octet-stream", "initial");
    edited.body = std::string("a\0b", 3);
    MustReject([&] { edited.ToString("localhost", "/"); });

    httprequest request;
    request.method = "POST";
    request.body = "abc";
    for (auto length : {"", " ", "+3", "-3", "3x", "3,3", "2", "4",
                        "18446744073709551616"}) {
        request.headers = {{"cOnTeNt-LeNgTh", length}};
        MustReject([&] { request.ToString("localhost", "/"); });
    }
    request.headers = {{"content-length", "\t003 "}};
    if (!request.ToString("localhost", "/").ends_with("\r\n\r\nabc")) {
        throw std::runtime_error("Valid byte length rejected");
    }
    request.AddHeader("Content-Length", "3");
    MustReject([&] { request.ToString("localhost", "/"); });
    request.headers = {{"Content-Length", "3"}, {"Transfer-Encoding", "chunked"}};
    MustReject([&] { request.ToString("localhost", "/"); });
    std::swap(request.headers[0], request.headers[1]);
    MustReject([&] { request.ToString("localhost", "/"); });
}
} // namespace

int main() {
    try {
        CheckFraming();
        MustReject([] { gcs::GetMedia("my-bucket", "a", "bad\ntoken"); });
        MustReject([] { gcs::PutMedia("my-bucket", "a", "test", "-0", ""); });
        MustReject([] { gcs::GetMedia("my-bucket", std::string("a\0b", 3), "test"); });
        MustReject([] { gcs::GetMediaIfNotGeneration("my-bucket", "a", "test", "0"); });
        MustReject([] { gcs::GetMediaIfNotGeneration("my-bucket", "a", "test", "-1"); });
        MustReject([] { gcs::GetMediaIfNotGeneration("my-bucket", "a", "test", "01"); });
        MustReject([] { gcs::DeleteObject("my-bucket", "a", "test", "0"); });
        MustReject([] { gcs::DeleteObject("my-bucket", "a", "test", "+5"); });
        MustReject([] { gcs::DeleteObject("my-bucket", "a", "bad\ntoken", "5"); });
        const auto conditional = gcs::GetMediaIfNotGeneration("my-bucket", "a/b", "test", "42");
        if (!conditional.starts_with("GET /storage/v1/b/my-bucket/o/a%2Fb?alt=media&ifGenerationNotMatch=42 HTTP/1.1\r\n")) {
            throw std::runtime_error("Unexpected conditional read wire format");
        }
        const auto removed = gcs::DeleteObject("my-bucket", "a/b", "test", "42");
        if (!removed.starts_with("DELETE /storage/v1/b/my-bucket/o/a%2Fb?ifGenerationMatch=42 HTTP/1.1\r\n")) {
            throw std::runtime_error("Unexpected conditional delete wire format");
        }
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
