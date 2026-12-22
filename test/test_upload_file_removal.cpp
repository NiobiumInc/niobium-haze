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
// The names of a program's upload files and their removal (core/upload_files.hpp), which every
// build does: a finalize leaves none of an earlier recording's, with or without the nbbf
// library that writes them.

#include "common/errors.hpp"
#include "core/upload_files.hpp"
#include "integration_helpers.hpp"
#include "labelled_program.hpp"

#include <catch2/catch_message.hpp>
#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <haze/haze.h>
#include <haze/haze_types.h>
#include <iterator>
#include <string>
#include <vector>

namespace {

namespace fs = std::filesystem;

using haze::test::labelled::configure;
using haze::test::labelled::residues;
using haze::test::mrp2::kBase;
using haze::test::mrp2::kBytes;

// An unlabelled program y = a + a over kBase, tagged: one sr_addp per prime.
struct Sum {
    std::vector<void *> a, y;
};
Sum record_sum(uint64_t seed) {
    Sum s{.a = haze::test::allocate_and_h2d_residues(residues(seed), kBase),
          .y = haze::test::allocate_dst_residues(kBase.size(), kBytes)};
    REQUIRE(hazeAddMrp(s.y.data(), haze::test::to_const(s.a).data(),
                       haze::test::to_const(s.a).data(), kBase.data(), kBase.size(),
                       nullptr) == HAZE_SUCCESS);
    for (void *p : s.y)
        REQUIRE(hazeTagOutput(p) == HAZE_SUCCESS);
    return s;
}
void free_sum(const Sum &s) {
    haze::test::free_all_residues(s.a);
    haze::test::free_all_residues(s.y);
}

// How many additions the trace at `stem` records.
std::size_t additions_in_trace(const fs::path &stem) {
    std::ifstream in(fs::path(stem).concat(".fhetch"));
    REQUIRE(in.good());
    const std::string trace{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    std::size_t count = 0;
    for (std::size_t at = trace.find("sr_addp "); at != std::string::npos;
         at = trace.find("sr_addp ", at + 1))
        ++count;
    return count;
}

// Stands in for each upload file and label index an earlier recording at `stem` left.
void leave_earlier_uploads(const fs::path &stem) {
    fs::create_directories(stem.parent_path());
    for (const haze::UploadKind &kind : haze::kUploadKinds) {
        const fs::path upload = haze::upload_file_path(stem, kind);
        std::ofstream(upload) << "earlier";
        std::ofstream(haze::label_index_path(upload)) << "earlier";
        REQUIRE(fs::exists(upload));
        REQUIRE(fs::exists(haze::label_index_path(upload)));
    }
}

} // namespace

TEST_CASE("upload files: their names", "[unit]") {
    const fs::path stem = fs::path("dir") / "prog";
    std::vector<std::string> names;
    for (const haze::UploadKind &kind : haze::kUploadKinds) {
        const fs::path upload = haze::upload_file_path(stem, kind);
        names.push_back(upload.string());
        names.push_back(haze::label_index_path(upload).string());
    }
    REQUIRE(names == std::vector<std::string>{"dir/prog.inputs.nbbf", "dir/prog.inputs.nbli",
                                              "dir/prog.keys.nbbf", "dir/prog.keys.nbli",
                                              "dir/prog.constants.nbbf",
                                              "dir/prog.constants.nbli"});
}

TEST_CASE("upload files: removal takes every file, and one that stays is an error", "[unit]") {
    const fs::path dir{"haze_upload_files_removal"};
    fs::remove_all(dir);
    const fs::path stem = dir / "prog";
    leave_earlier_uploads(stem);
    REQUIRE(haze::remove_upload_files(stem).has_value());
    REQUIRE(fs::is_empty(dir));
    // Nothing there is no error.
    REQUIRE(haze::remove_upload_files(stem).has_value());

    // A directory with something in it cannot be removed as a file: the rest still go.
    leave_earlier_uploads(stem);
    const fs::path stays = haze::upload_file_path(stem, haze::kUploadKinds.front());
    fs::remove(stays);
    fs::create_directories(stays / "held");
    const auto removed = haze::remove_upload_files(stem);
    REQUIRE_FALSE(removed.has_value());
    REQUIRE(removed.error() == haze::HazeInternalError::UploadFileFailed);
    for (const haze::UploadKind &kind : haze::kUploadKinds) {
        const fs::path upload = haze::upload_file_path(stem, kind);
        CAPTURE(upload);
        REQUIRE(fs::exists(upload) == (upload == stays));
        REQUIRE_FALSE(fs::exists(haze::label_index_path(upload)));
    }
    fs::remove_all(dir);
}

TEST_CASE("upload files: a finalize removes an earlier recording's", "[integration]") {
    const std::string name = "haze_upload_files_earlier";
    const fs::path dir = configure(name);
    const fs::path stem = dir / name;
    leave_earlier_uploads(stem);

    // A program without labels: nothing to upload, in any build.
    const Sum sum = record_sum(51);
    REQUIRE(hazeWriteProgram() == HAZE_SUCCESS);

    // The trace is where the stand-ins were left, so they were this program's.
    REQUIRE(fs::exists(fs::path(stem).concat(".fhetch")));
    for (const haze::UploadKind &kind : haze::kUploadKinds) {
        const fs::path upload = haze::upload_file_path(stem, kind);
        CAPTURE(upload);
        REQUIRE_FALSE(fs::exists(upload));
        REQUIRE_FALSE(fs::exists(haze::label_index_path(upload)));
    }

    free_sum(sum);
    REQUIRE(hazeDeviceReset() == HAZE_SUCCESS);
    fs::remove_all(dir);
}

TEST_CASE("upload files: one that cannot be removed fails the finalize, not the session",
          "[integration]") {
    const std::string name = "haze_upload_files_unremovable";
    const fs::path dir = configure(name);
    const fs::path stem = dir / name;
    // A directory with something in it where an earlier recording's upload file would be.
    const fs::path stays = haze::upload_file_path(stem, haze::kUploadKinds.front());
    fs::create_directories(stays / "held");

    const Sum first = record_sum(52);
    REQUIRE(hazeWriteProgram() == HAZE_ERROR_INTERNAL);
    REQUIRE_THAT(hazeGetLastErrorMessage(),
                 Catch::Matchers::ContainsSubstring(stays.filename().string()));

    // The failed finalize stopped the recorder: without a reset, the next recording is a trace
    // of its own, holding its one addition per prime and none of the first's.
    fs::remove_all(stays);
    const Sum second = record_sum(53);
    REQUIRE(hazeWriteProgram() == HAZE_SUCCESS);
    REQUIRE(additions_in_trace(stem) == kBase.size());

    free_sum(first);
    free_sum(second);
    REQUIRE(hazeDeviceReset() == HAZE_SUCCESS);
    fs::remove_all(dir);
}
