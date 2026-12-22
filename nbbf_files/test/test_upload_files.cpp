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
// The upload files of a written program (core/upload_files.hpp): each labelled input, key and
// constant in the NBBF file of its kind, under its label, its big polynomials in order, with the
// words it was uploaded with, declared in the form it was uploaded in, each prime found by value
// and at the binding record's root; nothing for an object recorded without its words, or for a
// kind an earlier recording had and this one has not; and what a failed write leaves. Built only
// with the nbbf library.

#include "common/errors.hpp"
#include "core/upload_files.hpp"
#include "integration_helpers.hpp"
#include "labelled_program.hpp"

#include <algorithm>
#include <catch2/catch_message.hpp>
#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <haze/haze.h>
#include <haze/haze_types.h>
#include <nbbf/label_index.hpp>
#include <nbbf/nbbf.hpp>
#include <niobium/binding_record.h>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace {

namespace fs = std::filesystem;
namespace binding = niobium::binding;

using haze::test::labelled::configure;
using haze::test::labelled::minimal_root;
using haze::test::labelled::other_root;
using haze::test::labelled::residues;
using haze::test::labelled::written;
using haze::test::mrp2::kBase;
using haze::test::mrp2::kBytes;
using haze::test::mrp2::kRingDim;

using Limbs = std::vector<std::vector<uint64_t>>; // one big polynomial, limb i under kBase[i]

// The upload of `kind` of the program whose binding record or trace is `beside`.
fs::path upload_of(const fs::path &beside, binding::Kind kind) {
    const auto *const found = std::ranges::find(haze::kUploadKinds, kind, &haze::UploadKind::kind);
    REQUIRE(found != haze::kUploadKinds.end());
    return haze::upload_file_path(fs::path(beside).replace_extension(), *found);
}

void require_no_upload(const fs::path &beside, binding::Kind kind) {
    const fs::path upload = upload_of(beside, kind);
    CAPTURE(upload);
    REQUIRE_FALSE(fs::exists(upload));
    REQUIRE_FALSE(fs::exists(haze::label_index_path(upload)));
}

// No upload of any kind beside `beside`, nor a temp file of one in its directory.
void require_no_uploads(const fs::path &beside) {
    for (const haze::UploadKind &kind : haze::kUploadKinds)
        require_no_upload(beside, kind.kind);
    REQUIRE(std::ranges::none_of(fs::directory_iterator(beside.parent_path()),
                                 [](const fs::directory_entry &e) {
                                     const std::string name = e.path().filename().string();
                                     return name.contains(".nbbf") || name.contains(".nbli");
                                 }));
}

// How an upload declares a big polynomial: its form, and whether its primes carry a root (those
// an evaluation-form block of the same file uses).
struct Declared {
    nbbf::Domain domain = nbbf::Domain::Evaluation;
    nbbf::Order order = nbbf::Order::BitReversed;
    bool rooted = true;
};
constexpr Declared kCoefficient = {
    .domain = nbbf::Domain::Coefficient, .order = nbbf::Order::Natural, .rooted = false};

// `upload` holds exactly `labels` objects, their big polynomials numbered densely from 0 in the
// index's order, and `label` is exactly `expected`, big polynomial by big polynomial: each limb
// under its own prime, declared as `declared` says, each prime at `record`'s root or at none.
void require_object(const fs::path &upload, const std::string &label,
                    const std::vector<Limbs> &expected, const binding::BindingRecord &record,
                    std::size_t labels, const Declared &declared = {}) {
    CAPTURE(upload, label);
    REQUIRE(haze::label_index_path(upload) == nbbf::default_label_index_path(upload));
    const auto file = nbbf::MappedFile::open(upload);
    REQUIRE(file.has_value());
    const auto index = nbbf::LabelIndex::read(haze::label_index_path(upload));
    REQUIRE(index.has_value());
    REQUIRE(index->check_against(file->view()).has_value());
    REQUIRE(index->entries().size() == labels);
    uint32_t next_poly = 0;
    for (const auto &entry : index->entries()) {
        REQUIRE(entry.first_poly == next_poly);
        next_poly += entry.poly_count;
    }
    const nbbf::Layout &layout = file->view().layout();
    REQUIRE(layout.header().num_polys == next_poly);
    const auto *entry = index->find(label);
    REQUIRE(entry != nullptr);
    REQUIRE(entry->poly_count == expected.size());

    for (uint32_t poly = 0; poly < entry->poly_count; ++poly) {
        CAPTURE(poly);
        // A polynomial's blocks come in its upload's prime order, so each is matched by prime.
        const auto blocks = layout.poly_blocks(entry->first_poly + poly);
        REQUIRE(blocks.size() == kBase.size());
        for (const uint32_t b : blocks) {
            const nbbf::BlockEntry &block = layout.blocks()[b];
            const uint64_t q = layout.modulus_of(b);
            const auto limb = std::ranges::find(kBase, q);
            const auto prime = std::ranges::find(record.moduli, q);
            REQUIRE(limb != kBase.end());
            REQUIRE(prime != record.moduli.end());
            const uint64_t root =
                record.roots[static_cast<std::size_t>(prime - record.moduli.begin())];
            REQUIRE(root != 0);
            REQUIRE(layout.roots()[block.modulus_index] == (declared.rooted ? root : 0));
            REQUIRE(block.ring_dim == kRingDim);
            REQUIRE(nbbf::domain_of(block) == declared.domain);
            REQUIRE(nbbf::order_of(block) == declared.order);
            const std::span<const uint64_t> words = file->view().block_data(b);
            REQUIRE(std::vector<uint64_t>(words.begin(), words.end()) ==
                    expected[poly][static_cast<std::size_t>(limb - kBase.begin())]);
        }
    }
}

std::vector<void *> upload(uint64_t seed, std::optional<hazePolyFormat> format = std::nullopt) {
    return haze::test::allocate_and_h2d_residues(residues(seed), kBase, format);
}

// dst = a + b over `base`, tagged as an output.
std::vector<void *> sum(const std::vector<void *> &a, const std::vector<void *> &b,
                        const std::vector<uint64_t> &base = kBase) {
    std::vector<void *> dst = haze::test::allocate_dst_residues(base.size(), kBytes);
    REQUIRE(hazeAddMrp(dst.data(), haze::test::to_const(a).data(), haze::test::to_const(b).data(),
                       base.data(), base.size(), nullptr) == HAZE_SUCCESS);
    for (void *p : dst)
        REQUIRE(hazeTagOutput(p) == HAZE_SUCCESS);
    return dst;
}

void free_groups(const std::vector<std::vector<void *>> &groups) {
    for (const auto &ptrs : groups)
        haze::test::free_all_residues(ptrs);
}

// The program's binding record, read from where it was written.
struct Record {
    fs::path file;
    binding::BindingRecord record;
};
Record written_record(const fs::path &dir) {
    const fs::path nbbr = written(dir, ".nbbr");
    REQUIRE_FALSE(nbbr.empty());
    return {.file = nbbr, .record = binding::BindingRecord::read(nbbr)};
}

} // namespace

TEST_CASE("upload files: each labelled object in the file of its kind", "[integration]") {
    const fs::path dir = configure("haze_upload_files");
    // A ciphertext x = (c0, c1), a one-digit key (b0, a0) and a constant w.
    const auto c0 = upload(21);
    const auto c1 = upload(22);
    const auto b0 = upload(23);
    const auto a0 = upload(24);
    const auto w = upload(25);
    const auto y = sum(sum(sum(c0, c1), sum(b0, a0)), w);
    // An input whose limbs are uploaded in another prime order than the program's.
    const std::vector<uint64_t> reversed(kBase.rbegin(), kBase.rend());
    const Limbs z_words = residues(26);
    const auto z =
        haze::test::allocate_and_h2d_residues({z_words.rbegin(), z_words.rend()}, reversed);
    const auto zz = sum(z, z, reversed);
    REQUIRE(hazeLabelInput(c0[0], "input:x", 0) == HAZE_SUCCESS);
    REQUIRE(hazeLabelInput(c1[0], "input:x", 1) == HAZE_SUCCESS);
    REQUIRE(hazeLabelInput(z[0], "input:z", 0) == HAZE_SUCCESS);
    REQUIRE(hazeLabelInput(b0[0], "key:relin", 0) == HAZE_SUCCESS);
    REQUIRE(hazeLabelInput(a0[0], "key:relin", 1) == HAZE_SUCCESS);
    REQUIRE(hazeLabelInput(w[0], "const:w", 0) == HAZE_SUCCESS);
    REQUIRE(hazeWriteProgram() == HAZE_SUCCESS);

    const auto [nbbr, record] = written_record(dir);
    REQUIRE(record.ring_dim == kRingDim);
    const fs::path inputs = upload_of(nbbr, binding::Kind::Input);
    require_object(inputs, "input:x", {residues(21), residues(22)}, record, 2);
    require_object(inputs, "input:z", {z_words}, record, 2);
    require_object(upload_of(nbbr, binding::Kind::Key), "key:relin", {residues(23), residues(24)},
                   record, 1);
    require_object(upload_of(nbbr, binding::Kind::Constant), "const:w", {residues(25)}, record, 1);

    free_groups({c0, c1, b0, a0, w, y, z, zz});
    REQUIRE(hazeDeviceReset() == HAZE_SUCCESS);
    fs::remove_all(dir);
}

TEST_CASE("upload files: an object's big polynomials in their order, not their uploads'",
          "[integration]") {
    const fs::path dir = configure("haze_upload_files_order");
    // Twelve uploads, so that their trace names do not sort as they were made (..._10 before
    // ..._2), labelled as one object in the reverse of the order they were uploaded in.
    constexpr uint32_t kPolys = 12;
    std::vector<std::vector<void *>> groups;
    groups.reserve(std::size_t{2} * kPolys);
    for (uint32_t i = 0; i < kPolys; ++i)
        groups.push_back(upload(100 + i));
    std::vector<void *> total = sum(groups[0], groups[1]);
    for (uint32_t i = 2; i < kPolys; ++i) {
        groups.push_back(total);
        total = sum(total, groups[i]);
    }
    groups.push_back(total);
    std::vector<Limbs> expected(kPolys);
    for (uint32_t i = 0; i < kPolys; ++i) {
        const uint32_t big_poly = kPolys - 1 - i;
        REQUIRE(hazeLabelInput(groups[i][0], "input:x", big_poly) == HAZE_SUCCESS);
        expected[big_poly] = residues(100 + i);
    }
    REQUIRE(hazeWriteProgram() == HAZE_SUCCESS);

    const auto [nbbr, record] = written_record(dir);
    require_object(upload_of(nbbr, binding::Kind::Input), "input:x", expected, record, 1);

    free_groups(groups);
    REQUIRE(hazeDeviceReset() == HAZE_SUCCESS);
    fs::remove_all(dir);
}

TEST_CASE("upload files: each prime at the caller's NTT root", "[integration]") {
    const std::vector<uint64_t> roots = {other_root(kBase[0]), other_root(kBase[1])};
    const fs::path dir = configure("haze_upload_files_caller_roots", &roots);
    const auto x = upload(71);
    const auto y = sum(x, x);
    REQUIRE(hazeLabelInput(x[0], "input:x", 0) == HAZE_SUCCESS);
    REQUIRE(hazeWriteProgram() == HAZE_SUCCESS);

    const auto [nbbr, record] = written_record(dir);
    // The record's roots are the caller's, none of them the minimal one, and require_object
    // holds the upload's to the record's.
    for (std::size_t i = 0; i < kBase.size(); ++i) {
        const auto prime = std::ranges::find(record.moduli, kBase[i]);
        REQUIRE(prime != record.moduli.end());
        const uint64_t root = record.roots[static_cast<std::size_t>(prime - record.moduli.begin())];
        REQUIRE(root == roots[i]);
        REQUIRE(root != minimal_root(kBase[i]));
    }
    require_object(upload_of(nbbr, binding::Kind::Input), "input:x", {residues(71)}, record, 1);

    free_groups({x, y});
    REQUIRE(hazeDeviceReset() == HAZE_SUCCESS);
    fs::remove_all(dir);
}

TEST_CASE("upload files: none for an object recorded without its words", "[integration]") {
    const fs::path dir = configure("haze_upload_files_declared");
    // x is declared: its owner supplies its words. The constant w keeps its own.
    const std::vector<void *> x = haze::test::allocate_dst_residues(kBase.size(), kBytes);
    REQUIRE(hazeDeclareMrp(x.data(), kBytes, kBase.data(), kBase.size()) == HAZE_SUCCESS);
    const auto w = upload(31);
    const auto y = sum(x, w);
    REQUIRE(hazeLabelInput(x[0], "input:x", 0) == HAZE_SUCCESS);
    REQUIRE(hazeLabelInput(w[0], "const:w", 0) == HAZE_SUCCESS);
    REQUIRE(hazeWriteProgram() == HAZE_SUCCESS);

    const auto [nbbr, record] = written_record(dir);
    REQUIRE(record.find("input:x") != nullptr);
    require_no_upload(nbbr, binding::Kind::Input);
    require_no_upload(nbbr, binding::Kind::Key);
    require_object(upload_of(nbbr, binding::Kind::Constant), "const:w", {residues(31)}, record, 1);

    free_groups({x, w, y});
    REQUIRE(hazeDeviceReset() == HAZE_SUCCESS);
    fs::remove_all(dir);
}

TEST_CASE("upload files: a coefficient-form input is declared as one", "[integration]") {
    const fs::path dir = configure("haze_upload_files_coefficient");
    const auto c = upload(41, HAZE_POLY_FORMAT_COEFFICIENT);
    const auto k = upload(42);
    const auto y = haze::test::mrp2::record_ntt(c);
    const auto kk = sum(k, k);
    REQUIRE(hazeLabelInput(c[0], "input:c", 0) == HAZE_SUCCESS);
    REQUIRE(hazeLabelInput(k[0], "const:k", 0) == HAZE_SUCCESS);
    std::vector<void *> e;
    std::vector<void *> ee;
    Declared coefficient = kCoefficient;
    std::size_t inputs = 1;
    SECTION("alone in its file, whose primes then carry no root") {}
    SECTION("beside an evaluation-form input, whose primes carry their roots") {
        e = upload(43);
        ee = sum(e, e);
        REQUIRE(hazeLabelInput(e[0], "input:e", 0) == HAZE_SUCCESS);
        coefficient.rooted = true;
        inputs = 2;
    }
    REQUIRE(hazeWriteProgram() == HAZE_SUCCESS);

    const auto [nbbr, record] = written_record(dir);
    const fs::path file = upload_of(nbbr, binding::Kind::Input);
    require_object(file, "input:c", {residues(41)}, record, inputs, coefficient);
    if (!e.empty())
        require_object(file, "input:e", {residues(43)}, record, inputs);
    require_object(upload_of(nbbr, binding::Kind::Constant), "const:k", {residues(42)}, record, 1);

    free_groups({c, k, y, kk, e, ee});
    REQUIRE(hazeDeviceReset() == HAZE_SUCCESS);
    fs::remove_all(dir);
}

TEST_CASE("upload files: a kind the next recording of the program has not is gone",
          "[integration]") {
    const fs::path dir = configure("haze_upload_files_rerecorded");
    // First an input and a constant.
    const auto x = upload(81);
    const auto w = upload(82);
    const auto y = sum(x, w);
    REQUIRE(hazeLabelInput(x[0], "input:x", 0) == HAZE_SUCCESS);
    REQUIRE(hazeLabelInput(w[0], "const:w", 0) == HAZE_SUCCESS);
    REQUIRE(hazeWriteProgram() == HAZE_SUCCESS);
    const Record first = written_record(dir);
    require_object(upload_of(first.file, binding::Kind::Input), "input:x", {residues(81)},
                   first.record, 1);
    require_object(upload_of(first.file, binding::Kind::Constant), "const:w", {residues(82)},
                   first.record, 1);

    // Then, in the same directory, another input and no constant.
    const auto x2 = upload(83);
    const auto y2 = sum(x2, x2);
    REQUIRE(hazeLabelInput(x2[0], "input:x", 0) == HAZE_SUCCESS);
    REQUIRE(hazeWriteProgram() == HAZE_SUCCESS);
    const Record second = written_record(dir);
    REQUIRE(second.file == first.file);
    require_object(upload_of(second.file, binding::Kind::Input), "input:x", {residues(83)},
                   second.record, 1);
    require_no_upload(second.file, binding::Kind::Constant);
    require_no_upload(second.file, binding::Kind::Key);

    free_groups({x, w, y, x2, y2});
    REQUIRE(hazeDeviceReset() == HAZE_SUCCESS);
    fs::remove_all(dir);
}

// A word that is no residue of its prime: nbbf refuses its block.
TEST_CASE("upload files: what a failed write leaves", "[integration]") {
    const fs::path dir = configure("haze_upload_files_failed");
    Limbs bad = residues(63);
    bad[1][7] = kBase[1];
    const auto x = haze::test::allocate_and_h2d_residues(bad, kBase);
    const auto b0 = upload(62);
    const auto a0 = upload(64);
    const auto y = sum(x, sum(b0, a0));
    REQUIRE(hazeLabelInput(b0[0], "key:relin", 0) == HAZE_SUCCESS);
    REQUIRE(hazeLabelInput(a0[0], "key:relin", 1) == HAZE_SUCCESS);

    SECTION("a convenience file fails nothing, and is left out") {
        // The reason is recorded as a warning, which only HAZE_DEBUG=1 prints: nothing here to
        // assert on but that no failure detail is left pending.
        REQUIRE(hazeLabelInput(x[0], "input:x", 0) == HAZE_SUCCESS);
        REQUIRE(hazeWriteProgram() == HAZE_SUCCESS);
        const auto [nbbr, record] = written_record(dir);
        REQUIRE(record.find("input:x") != nullptr);
        require_no_upload(nbbr, binding::Kind::Input);
        require_object(upload_of(nbbr, binding::Kind::Key), "key:relin",
                       {residues(62), residues(64)}, record, 1);
        REQUIRE(g_error_detail.empty());
    }
    SECTION("the constants file fails the finalize, which leaves no upload") {
        // The keys file was whole before the constants file was refused.
        REQUIRE(hazeLabelInput(x[0], "const:w", 0) == HAZE_SUCCESS);
        REQUIRE(hazeWriteProgram() == HAZE_ERROR_INTERNAL);
        REQUIRE_THAT(hazeGetLastErrorMessage(), Catch::Matchers::ContainsSubstring("const:w"));
        const fs::path nbbr = written(dir, ".nbbr");
        REQUIRE_FALSE(nbbr.empty());
        require_no_uploads(nbbr);
    }

    free_groups({x, b0, a0, y});
    REQUIRE(hazeDeviceReset() == HAZE_SUCCESS);
    fs::remove_all(dir);
}
