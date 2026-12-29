#include "gcs_request.h"
#include <array>
#include <cstdio>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>

namespace {
bool IsPipe(int fd) {
    struct stat info{};
    return fstat(fd, &info) == 0 && S_ISFIFO(info.st_mode);
}

std::string ReadToken() {
    std::string token;
    for (;;) {
        const int c = std::fgetc(stdin);
        if (c == '\n') return token;
        if (c == EOF || token.size() == gcs::MaxTokenBytes) {
            throw std::invalid_argument("Missing or oversized token line");
        }
        token += static_cast<char>(c);
    }
}

std::string ReadBody(std::size_t limit) {
    std::array<char, 65536> block;
    std::string data;
    for (;;) {
        const auto size = std::fread(block.data(), 1, block.size(), stdin);
        if (size > limit - data.size()) {
            throw std::length_error("Unexpected body or oversized upload");
        }
        data.append(block.data(), size);
        if (std::ferror(stdin)) throw std::runtime_error("Input failure");
        if (std::feof(stdin)) return data;
    }
}
} // namespace

int main(int argc, char **argv) {
    const bool stat = argc == 4 && std::string_view(argv[1]) == "stat";
    const bool get = (argc == 4 || argc == 5) && std::string_view(argv[1]) == "get";
    const bool put = argc == 5 && std::string_view(argv[1]) == "put";
    if ((!stat && !get && !put) || !IsPipe(STDIN_FILENO) || !IsPipe(STDOUT_FILENO)) {
        std::fputs("Use private pipes with gcs-request stat BUCKET OBJECT, "
                   "get BUCKET OBJECT [GENERATION] or put BUCKET OBJECT GENERATION\n",
                   stderr);
        return 2;
    }
    try {
        const auto token = ReadToken();
        auto data = ReadBody(put ? gcs::MaxMediaBytes : 0);
        std::string wire;
        if (put) {
            wire = gcs::PutMedia(argv[2], argv[3], token, argv[4], std::move(data));
        } else if (stat) {
            wire = gcs::GetMetadata(argv[2], argv[3], token);
        } else if (argc == 5) {
            wire = gcs::GetMedia(argv[2], argv[3], token, argv[4]);
        } else {
            wire = gcs::GetMedia(argv[2], argv[3], token);
        }
        if (std::fwrite(wire.data(), 1, wire.size(), stdout) != wire.size() ||
            std::fflush(stdout) != 0) {
            return 1;
        }
    } catch (const std::exception &) {
        // Neither the input nor the serialized request may appear in diagnostics.
        std::fputs("Cannot construct Cloud Storage request\n", stderr);
        return 1;
    }
    return 0;
}
