// Copyright (C) 2026, All rights reserved by Niobium Microsystems.
// The contents of this file and all related materials provided herein (the
// "Product") may not be used except pursuant to a separate written
// agreement signed by a duly authorized officer of Niobium Microsystems,
// Inc. (a "License Agreement").
// Without limiting the foregoing, you may not, at any time or for any
// reason, directly or indirectly, in whole or in part: (i) copy, modify,
// or create derivative works of the Product; (ii) rent, lease, lend, sell,
// sublicense, assign, distribute, publish, transfer, or otherwise make
// available the Product; (iii) reverse engineer, disassemble, decompile,
// decode, or adapt the Product; or (iv) remove any proprietary notices
// from the Product.
//
// The names of a program's upload files and their removal: what every build does, with or
// without the nbbf library that writes them.

#include "core/upload_files.hpp"

#include "common/errors.hpp"

#include <expected>
#include <filesystem>
#include <string>
#include <system_error>

namespace haze {

namespace {

// Removes `path`; false, recorded, when it stays.
bool remove_file(const std::filesystem::path &path) {
    std::error_code ec;
    std::filesystem::remove(path, ec);
    if (!ec)
        return true;
    record_internal_error(HazeInternalError::UploadFileFailed,
                          (path.string() + " cannot be removed: " + ec.message()).c_str());
    return false;
}

} // namespace

std::filesystem::path upload_file_path(const std::filesystem::path &stem, const UploadKind &kind) {
    return stem.string() + std::string(kind.suffix);
}

std::filesystem::path label_index_path(const std::filesystem::path &upload) {
    return std::filesystem::path(upload).replace_extension(".nbli");
}

std::expected<void, HazeInternalError> remove_upload_files(const std::filesystem::path &stem,
                                                           const UploadKind &kind) noexcept {
    try {
        const std::filesystem::path upload = upload_file_path(stem, kind);
        const bool upload_gone = remove_file(upload);
        const bool index_gone = remove_file(label_index_path(upload));
        if (upload_gone && index_gone)
            return {};
    } catch (...) {
        record_internal_error(HazeInternalError::UploadFileFailed, "remove_upload_files threw");
    }
    return std::unexpected(HazeInternalError::UploadFileFailed);
}

std::expected<void, HazeInternalError>
remove_upload_files(const std::filesystem::path &stem) noexcept {
    std::expected<void, HazeInternalError> removed;
    for (const UploadKind &kind : kUploadKinds) {
        if (auto one = remove_upload_files(stem, kind); !one)
            removed = one;
    }
    return removed;
}

} // namespace haze
