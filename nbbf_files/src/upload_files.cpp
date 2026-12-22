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
// write_upload_files (core/upload_files.hpp) with the nbbf library. The only translation unit
// that includes nbbf: its headers and symbols stay out of libhaze's own sources, as OpenFHE's
// stay in the replay bridge.

#include "core/upload_files.hpp"

#include "common/errors.hpp"
#include "core/backend.hpp"
#include "core/input_spill.hpp"

#include <algorithm>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <filesystem>
#include <map>
#include <nbbf/label_index.hpp>
#include <nbbf/nbbf.hpp>
#include <niobium/binding_record.h>
#include <niobium/fhetch_api.h>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace haze {

namespace {

namespace binding = niobium::binding;
namespace fhetch = niobium::fhetch;

using Written = std::expected<void, HazeInternalError>;

// One big polynomial to write, and the form the spill store holds its words in.
struct Poly {
    const UploadPoly *upload;
    fhetch::Format format;
};

// The objects of one kind, by label, each with its big polynomials in order.
using Objects = std::map<std::string, std::vector<Poly>>;

// One upload: the plan of its blocks, and what each label names in it.
struct Layout {
    std::vector<uint64_t> moduli; // the record's primes this upload uses, in the record's order
    std::vector<uint64_t> roots;  // the record's, or 0 for a prime no evaluation block uses
    std::vector<nbbf::BlockSpec> blocks;
    std::vector<nbbf::LabelIndex::Entry> labels;
};

// `why` says which object or file, and what stopped it.
std::unexpected<HazeInternalError> refuse(const std::string &why) {
    record_internal_error(HazeInternalError::UploadFileFailed, why.c_str());
    return std::unexpected(HazeInternalError::UploadFileFailed);
}

// nbbf's result as haze's, its failure recorded with `what` it was for.
template <std::movable T>
std::expected<T, HazeInternalError> from_nbbf(nbbf::Result<T> result, const std::string &what) {
    if (!result)
        return refuse(what + ": " + result.error().message);
    return std::move(*result);
}

Written from_nbbf(const nbbf::Result<void> &result, const std::string &what) {
    if (!result)
        return refuse(what + ": " + result.error().message);
    return {};
}

std::expected<binding::BindingRecord, HazeInternalError>
read_record(const std::filesystem::path &file) {
    try {
        return binding::BindingRecord::read(file);
    } catch (const binding::RecordError &e) {
        return refuse(file.string() + ": " + e.what());
    }
}

// The objects of `kind` among `polys`, each one's big polynomials in order.
std::expected<Objects, HazeInternalError> objects_of(const UploadKind &kind,
                                                     std::span<const UploadPoly> polys) {
    Objects objects;
    for (const UploadPoly &poly : polys) {
        if (binding::kind_of_label(poly.label) != kind.kind)
            continue;
        const auto format = input_spill().named_format(poly.name);
        if (!format)
            return refuse(poly.label + ": input " + poly.name + " holds no words");
        objects[poly.label].push_back({.upload = &poly, .format = *format});
    }
    for (auto &[label, object] : objects)
        std::ranges::sort(object, {}, [](const Poly &p) { return p.upload->big_poly; });
    return objects;
}

// Each limb's block names its prime by value: the place of the limb's own modulus among the
// record's primes, then among those of them this upload uses. A block is declared as haze holds
// the residue, in the form the spill store recorded for it: evaluation form in the order
// fhetch's sr_ntt leaves it (slot j holds the value at root^(2 * brv(j) + 1)), declared
// bit-reversed, or coefficient form in natural order.
std::expected<Layout, HazeInternalError> layout_of(const Objects &objects,
                                                   const binding::BindingRecord &record) {
    Layout layout;
    std::vector<bool> used(record.moduli.size(), false);
    std::vector<bool> evaluated(record.moduli.size(), false);
    uint32_t poly_index = 0;
    for (const auto &[label, polys] : objects) {
        layout.labels.push_back({.label = label,
                                 .first_poly = poly_index,
                                 .poly_count = static_cast<uint32_t>(polys.size())});
        for (const Poly &poly : polys) {
            const bool evaluation = poly.format == fhetch::Format::Evaluation;
            for (const uint64_t modulus : poly.upload->moduli) {
                const auto found = std::ranges::find(record.moduli, modulus);
                if (found == record.moduli.end())
                    return refuse(label + " has a limb under " + std::to_string(modulus) +
                                  ", which is no prime of the binding record");
                const auto prime = static_cast<std::size_t>(found - record.moduli.begin());
                used.at(prime) = true;
                evaluated.at(prime) = evaluated.at(prime) || evaluation;
                // modulus_index is the prime's place in the record until the pass below.
                layout.blocks.push_back(
                    {.poly_index = poly_index,
                     .modulus_index = static_cast<uint16_t>(prime),
                     .ring_dim = record.ring_dim,
                     .domain = evaluation ? nbbf::Domain::Evaluation : nbbf::Domain::Coefficient,
                     .order = evaluation ? nbbf::Order::BitReversed : nbbf::Order::Natural});
            }
            ++poly_index;
        }
    }
    std::vector<uint16_t> place(record.moduli.size(), 0);
    for (std::size_t prime = 0; prime < record.moduli.size(); ++prime) {
        if (!used.at(prime))
            continue;
        place.at(prime) = static_cast<uint16_t>(layout.moduli.size());
        layout.moduli.push_back(record.moduli.at(prime));
        layout.roots.push_back(evaluated.at(prime) ? record.roots.at(prime) : 0);
    }
    for (nbbf::BlockSpec &block : layout.blocks)
        block.modulus_index = place.at(block.modulus_index);
    return layout;
}

// Writes the blocks of the object `label` to `writer`, whose file is `where`. One input's
// residues are in memory at a time: each is read from its snapshot as its blocks are written.
Written write_object(nbbf::StreamWriter &writer, const std::string &label,
                     const std::vector<Poly> &polys, const std::string &where) {
    const std::string block_of = label + " in " + where;
    for (const Poly &poly : polys) {
        const UploadPoly &upload = *poly.upload;
        const auto spilled = input_spill().read_named(upload.name);
        if (!spilled)
            return refuse(label + ": the words of input " + upload.name + " cannot be read");
        if (spilled->format != poly.format)
            return refuse(label + ": input " + upload.name +
                          " is not in the form its blocks were declared in");
        if (spilled->residues.size() != upload.moduli.size())
            return refuse(label + ": input " + upload.name + " holds " +
                          std::to_string(spilled->residues.size()) + " limbs, its value " +
                          std::to_string(upload.moduli.size()));
        for (const auto &residue : spilled->residues) {
            if (auto block = from_nbbf(writer.write_block(residue), block_of); !block)
                return block;
        }
    }
    return {};
}

// Writes `objects` to `file` and its label index beside it. nbbf writes each file beside its
// target and renames it there once whole, so no reader sees part of one.
Written write_upload(const std::filesystem::path &file, const Objects &objects,
                     const binding::BindingRecord &record, const nbbf::WriteOptions &options) {
    auto layout = layout_of(objects, record);
    if (!layout)
        return std::unexpected(layout.error());
    const std::string where = file.string();
    auto plan = from_nbbf(nbbf::Plan::make(layout->moduli, layout->blocks, layout->roots), where);
    if (!plan)
        return std::unexpected(plan.error());
    const nbbf::Sha256 digest = nbbf::header_digest(*plan);
    auto writer = from_nbbf(nbbf::StreamWriter::create(file, std::move(*plan), options), where);
    if (!writer)
        return std::unexpected(writer.error());
    for (const auto &[label, polys] : objects) {
        if (auto object = write_object(*writer, label, polys, where); !object)
            return object;
    }
    if (auto finished = from_nbbf(writer->finish(), where); !finished)
        return finished;
    // The label index last, over the complete file's header digest.
    const std::filesystem::path index_file = label_index_path(file);
    const auto index =
        from_nbbf(nbbf::LabelIndex::make(digest, std::move(layout->labels)), index_file.string());
    if (!index)
        return std::unexpected(index.error());
    return from_nbbf(index->write(index_file, options), index_file.string());
}

// Writes the upload of `kind`, if `polys` holds an object of it. `record` is the program's
// binding record once a kind has needed it: read then, and kept for the kinds after.
Written write_kind(const std::filesystem::path &stem, const UploadKind &kind,
                   std::span<const UploadPoly> polys,
                   std::optional<binding::BindingRecord> &record) {
    const auto objects = objects_of(kind, polys);
    if (!objects)
        return std::unexpected(objects.error());
    if (objects->empty())
        return {};
    if (!record) {
        auto read = read_record(CompilerBackend::binding_record_path(stem));
        if (!read)
            return std::unexpected(read.error());
        record = std::move(*read);
    }
    // Only a published file pays for the durable flush.
    return write_upload(upload_file_path(stem, kind), *objects, *record,
                        {.check_residues = true, .fsync_on_finish = kind.published});
}

// write_kind, with anything it throws a failure like any other, so that the kind alone decides
// what a failure costs.
Written write_kind_guarded(const std::filesystem::path &stem, const UploadKind &kind,
                           std::span<const UploadPoly> polys,
                           std::optional<binding::BindingRecord> &record) noexcept {
    try {
        return write_kind(stem, kind, polys, record);
    } catch (const std::exception &e) {
        record_internal_error(HazeInternalError::UploadFileFailed, e.what());
    } catch (...) {
        record_internal_error(HazeInternalError::UploadFileFailed, "writing an upload file threw");
    }
    return std::unexpected(HazeInternalError::UploadFileFailed);
}

// A failed write of a published kind leaves the program with no upload file: not that kind's,
// and not the convenience kinds' written before it, which would outlive a failed finalize.
void leave_no_uploads(const std::filesystem::path &stem) noexcept {
    if (!remove_upload_files(stem))
        record_internal_warning(HazeInternalError::UploadFileFailed,
                                "an upload file of the failed write could not be removed and "
                                "stays beside the program");
}

// A failed write of a convenience kind fails nothing: that kind is left without files, and what
// the failure recorded (`failure`) is taken back out of the pending error detail and recorded as
// a warning.
void leave_without(const std::filesystem::path &stem, const UploadKind &kind,
                   ErrorDetailCapture &failure) noexcept {
    static_cast<void>(remove_upload_files(stem, kind).has_value());
    try {
        const std::string why = std::string(kind.suffix) + " left out: " + failure.take();
        record_internal_warning(HazeInternalError::UploadFileFailed, why.c_str());
    } catch (...) {
        failure.discard();
        record_internal_warning(HazeInternalError::UploadFileFailed,
                                "a convenience upload file left out");
    }
}

} // namespace

std::expected<void, HazeInternalError>
write_upload_files(const std::filesystem::path &stem, std::span<const UploadPoly> polys) noexcept {
    std::optional<binding::BindingRecord> record;
    for (const UploadKind &kind : kUploadKinds) {
        ErrorDetailCapture failure;
        if (write_kind_guarded(stem, kind, polys, record))
            continue;
        if (kind.published) {
            leave_no_uploads(stem);
            return std::unexpected(HazeInternalError::UploadFileFailed);
        }
        leave_without(stem, kind, failure);
    }
    return {};
}

} // namespace haze
