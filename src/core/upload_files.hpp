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
// The labelled inputs, keys and constants of a recorded program, written as the uploads its
// binding record binds: one NBBF file and label index per kind, next to the program. They hold
// each object's words under its label and no address: the binding record alone says where each
// limb goes.
//
// Of the three, only the constants file belongs to a program that is published. The inputs and
// keys files are a convenience for tests and local tooling: whoever runs the program supplies
// their own inputs and keys, nothing may require those two files, and a failure to write one
// fails nothing.
//
// Their names and their removal are here for every build (upload_files.cpp); they are written
// only by a build with the nbbf library (nbbf_files/src/upload_files.cpp), and by none
// otherwise (upload_files_none.cpp).
#pragma once

#include "common/errors.hpp"

#include <array>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <niobium/binding_record.h>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace haze {

// One big polynomial of a labelled object: the trace input `name` holds its limbs, one per prime
// of `moduli`, in the order the input spill store keeps them under that name.
struct UploadPoly {
    std::string label;
    uint32_t big_poly = 0;
    std::string name;
    std::vector<uint64_t> moduli;
};

// A kind of object that is uploaded: what its file adds to the program's stem, and whether that
// file belongs to a published program (else it is a convenience). An output is none.
struct UploadKind {
    niobium::binding::Kind kind;
    std::string_view suffix;
    bool published;
};
inline constexpr std::array kUploadKinds{
    UploadKind{.kind = niobium::binding::Kind::Input, .suffix = ".inputs.nbbf", .published = false},
    UploadKind{.kind = niobium::binding::Kind::Key, .suffix = ".keys.nbbf", .published = false},
    UploadKind{
        .kind = niobium::binding::Kind::Constant, .suffix = ".constants.nbbf", .published = true},
};

// The upload file of `kind` for the program at `stem`, and the label index of an upload file
// (".nbli" in place of its ".nbbf").
[[nodiscard]] std::filesystem::path upload_file_path(const std::filesystem::path &stem,
                                                     const UploadKind &kind);
[[nodiscard]] std::filesystem::path label_index_path(const std::filesystem::path &upload);

// Removes the upload file and label index of `kind`, or of every kind, at `stem`; one that is
// not there is no error. Every file is tried; UploadFileFailed, naming each that stays.
[[nodiscard]] std::expected<void, HazeInternalError>
remove_upload_files(const std::filesystem::path &stem, const UploadKind &kind) noexcept;
[[nodiscard]] std::expected<void, HazeInternalError>
remove_upload_files(const std::filesystem::path &stem) noexcept;

// Writes the upload file and label index of each kind `polys` holds an object of, from the
// residues the input spill store snapshotted under each name; the caller has removed those of
// an earlier recording. Every label is an input, key or constant label, and every poly holds
// its words: the caller leaves out an object recorded without them (hazeDeclareMrp), which its
// owner supplies. Each block is declared in the form the spill store recorded for its input.
// The primes and their roots are those of the binding record at `stem`, which must be written
// when `polys` is not empty; a limb's prime is found there by value.
//
// A published kind is written durably, and its failure is the call's: UploadFileFailed, the
// detail naming the label or file and the reason, and no upload file of any kind left. A
// convenience kind is written without the durable flush, and its failure is only a warning
// (record_internal_warning) that leaves that kind without files.
//
// A build without the nbbf library writes nothing and succeeds. Called under
// EpochState::mutex_; reaches only the input spill store, a leaf.
[[nodiscard]] std::expected<void, HazeInternalError>
write_upload_files(const std::filesystem::path &stem, std::span<const UploadPoly> polys) noexcept;

} // namespace haze
