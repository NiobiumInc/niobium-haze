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
// write_upload_files for a build without the nbbf library (HAZE_WITH_NBBF off): nothing to
// write the uploads with, so a recording has none.

#include "common/errors.hpp"
#include "core/upload_files.hpp"

#include <expected>
#include <filesystem>
#include <span>

namespace haze {

std::expected<void, HazeInternalError>
write_upload_files(const std::filesystem::path & /*stem*/,
                   std::span<const UploadPoly> /*polys*/) noexcept {
    return {};
}

} // namespace haze
