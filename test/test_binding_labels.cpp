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
// hazeLabelInput / hazeLabelOutput: the labels reach the written program as its binding record
// and output metadata, each limb at its upload's or output's trace address and each prime at the
// root haze transforms it at; a label lasts the epoch whatever happens at its addresses, and one
// whose output stops being pending fails the finalize; what can be refused at the call is, a label
// set that cannot make one record fails the finalize with nothing recorded, no label outlives
// its epoch, and hazeDropLabels drops every one before it.

#include "integration_helpers.hpp"
#include "math/math-hal.h"
#include "math/nbtheory.h"

#include <algorithm>
#include <array>
#include <catch2/catch_message.hpp>
#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <haze/haze.h>
#include <haze/haze_types.h>
#include <haze/replay_bridge.h>
#include <ios>
#include <iterator>
#include <niobium/binding_record.h>
#include <niobium/output_metadata.h>
#include <string>
#include <vector>

namespace {

namespace fs = std::filesystem;
namespace binding = niobium::binding;

using haze::test::input_group_name;
using haze::test::mrp2::kBase;
using haze::test::mrp2::kBytes;
using haze::test::mrp2::kRingDim;

constexpr hazeOutputMetadata kMetadata = {
    .scaling_factor = 1099511627776.0, .noise_scale_deg = 2, .slots = 8};

uint64_t minimal_root(uint64_t q) {
    return lbcrypto::RootOfUnity<NativeInteger>(2 * kRingDim, NativeInteger(q)).ConvertToInt();
}

uint64_t mul_mod(uint64_t a, uint64_t b, uint64_t q) {
    return static_cast<uint64_t>(static_cast<__uint128_t>(a) * b % q);
}

// Another primitive root than the minimal one: its cube, an odd power.
uint64_t other_root(uint64_t q) {
    const uint64_t r = minimal_root(q);
    return mul_mod(mul_mod(r, r, q), r, q);
}

// Resets and configures `name` over kBase, with `roots` as the caller's NTT roots when given.
fs::path configure(const std::string &name, const std::vector<uint64_t> *roots = nullptr) {
    REQUIRE(hazeDeviceReset() == HAZE_SUCCESS);
    const fs::path dir{name};
    fs::remove_all(dir);
    const hazeFheParams fhe = {.ring_dim = kRingDim,
                               .moduli = kBase.data(),
                               .moduli_count = kBase.size(),
                               .twiddle_generators = roots == nullptr ? nullptr : roots->data(),
                               .twiddle_count = roots == nullptr ? 0 : roots->size()};
    const hazeReplayConfig replay = {
        .target = "FUNC_SIM", .program_name = name.c_str(), .reduced_noise = 1};
    REQUIRE(hazeConfigureDevice(&fhe, &replay) == HAZE_SUCCESS);
    REQUIRE(hazeReplayBridgeInitCryptoContext(kRingDim, kBase[0]) == HAZE_SUCCESS);
    return dir;
}

std::vector<std::vector<uint64_t>> residues(uint64_t seed) {
    std::vector<std::vector<uint64_t>> out;
    out.reserve(kBase.size());
    for (const uint64_t q : kBase)
        out.push_back(haze::test::make_residue(q, seed, kRingDim));
    return out;
}

// A ciphertext x = (c0, c1) and a one-digit key (b0, a0) uploaded, y = (c0 + c1, c1 * a0)
// computed and tagged, each component of y described with kMetadata.
struct Program {
    std::vector<void *> c0, c1, b0, a0, y0, y1;
};

std::vector<void *> computed(hazeError_t (*op)(void *const *, const void *const *,
                                               const void *const *, const uint64_t *, size_t,
                                               hazeStream_t),
                             const std::vector<void *> &a, const std::vector<void *> &b) {
    std::vector<void *> dst = haze::test::allocate_dst_residues(kBase.size(), kBytes);
    REQUIRE(op(dst.data(), haze::test::to_const(a).data(), haze::test::to_const(b).data(),
               kBase.data(), kBase.size(), nullptr) == HAZE_SUCCESS);
    for (void *p : dst)
        REQUIRE(hazeTagOutput(p) == HAZE_SUCCESS);
    return dst;
}

Program record_program() {
    Program p;
    p.c0 = haze::test::allocate_and_h2d_residues(residues(11), kBase);
    p.c1 = haze::test::allocate_and_h2d_residues(residues(12), kBase);
    p.b0 = haze::test::allocate_and_h2d_residues(residues(13), kBase);
    p.a0 = haze::test::allocate_and_h2d_residues(residues(14), kBase);
    p.y0 = computed(hazeAddMrp, p.c0, p.c1);
    p.y1 = computed(hazeMulMrp, p.c1, p.a0);
    REQUIRE(hazeSetOutputMetadata(p.y0[0], &kMetadata) == HAZE_SUCCESS);
    REQUIRE(hazeSetOutputMetadata(p.y1[0], &kMetadata) == HAZE_SUCCESS);
    return p;
}

void label_inputs(const Program &p) {
    REQUIRE(hazeLabelInput(p.c0[1], "input:x", 0) == HAZE_SUCCESS); // any residue names the group
    REQUIRE(hazeLabelInput(p.c1[0], "input:x", 1) == HAZE_SUCCESS);
    REQUIRE(hazeLabelInput(p.b0[0], "key:relin", 0) == HAZE_SUCCESS);
    REQUIRE(hazeLabelInput(p.a0[0], "key:relin", 1) == HAZE_SUCCESS);
}

void label_outputs(const Program &p) {
    REQUIRE(hazeLabelOutput(p.y0[0], "output:y", 0) == HAZE_SUCCESS);
    REQUIRE(hazeLabelOutput(p.y1[1], "output:y", 1) == HAZE_SUCCESS);
}

void free_program(const Program &p) {
    for (const auto *ptrs : {&p.c0, &p.c1, &p.b0, &p.a0, &p.y0, &p.y1})
        haze::test::free_all_residues(*ptrs);
}

// The program's file with `extension`, or an empty path if it wrote none.
fs::path written(const fs::path &dir, const std::string &extension) {
    const auto entries = fs::directory_iterator(dir);
    const auto it = std::ranges::find_if(
        entries, [&](const fs::directory_entry &e) { return e.path().extension() == extension; });
    return it == fs::directory_iterator() ? fs::path() : it->path();
}

std::string text_of(const fs::path &p) {
    std::ifstream in(p);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

// .ids layout (cereal_io.h): [uint64 count][uint64 addr_id]*count.
std::vector<uint64_t> read_ids(const fs::path &p) {
    std::ifstream in(p, std::ios::binary);
    REQUIRE(in.good());
    uint64_t count = 0;
    in.read(reinterpret_cast<char *>(&count), sizeof(count));
    std::vector<uint64_t> ids(count);
    in.read(reinterpret_cast<char *>(ids.data()),
            static_cast<std::streamsize>(count * sizeof(uint64_t)));
    REQUIRE(in.good());
    return ids;
}

// Big polynomial `poly`'s limb addresses of `object`, in modulus order.
std::vector<uint64_t> addresses_of(const binding::Object &object, uint16_t poly) {
    std::vector<uint64_t> out;
    for (const auto &run : object.runs) {
        if (run.big_poly != poly)
            continue;
        for (uint16_t k = 0; k < run.limb_count; ++k)
            out.push_back(run.first_address + k);
    }
    return out;
}

uint64_t root_of(const binding::BindingRecord &record, uint64_t q) {
    const auto it = std::ranges::find(record.moduli, q);
    REQUIRE(it != record.moduli.end());
    return record.roots[static_cast<std::size_t>(std::distance(record.moduli.begin(), it))];
}

void require_no_binding_files(const fs::path &dir) {
    REQUIRE(fs::exists(dir / "fhetch_replay.json"));
    REQUIRE(written(dir, ".nbbr").empty());
    REQUIRE(written(dir, ".nbom").empty());
}

} // namespace

TEST_CASE("binding labels: the written program carries them", "[integration]") {
    const fs::path dir = configure("haze_labels_written");
    const Program p = record_program();
    const std::string x0 = input_group_name(p.c0[0]);
    const std::string x1 = input_group_name(p.c1[0]);
    label_inputs(p);
    label_outputs(p);
    REQUIRE(hazeWriteProgram() == HAZE_SUCCESS);

    const auto nbbr = written(dir, ".nbbr");
    const auto nbom = written(dir, ".nbom");
    REQUIRE_FALSE(nbbr.empty());
    REQUIRE_FALSE(nbom.empty());
    const std::string config = text_of(dir / "fhetch_replay.json");
    REQUIRE(config.find(nbbr.filename().string()) != std::string::npos);
    REQUIRE(config.find(nbom.filename().string()) != std::string::npos);

    const auto record = binding::BindingRecord::read(nbbr);
    REQUIRE(record.ring_dim == kRingDim);
    for (const uint64_t q : kBase)
        REQUIRE(root_of(record, q) == minimal_root(q));
    REQUIRE(record.objects.size() == 3);

    const auto *x = record.find("input:x");
    const auto *relin = record.find("key:relin");
    const auto *y = record.find("output:y");
    REQUIRE(x != nullptr);
    REQUIRE(relin != nullptr);
    REQUIRE(y != nullptr);
    REQUIRE((x->kind == binding::Kind::Input && x->poly_count == 2));
    REQUIRE((relin->kind == binding::Kind::Key && relin->poly_count == 2));
    REQUIRE((y->kind == binding::Kind::Output && y->poly_count == 2));
    // Each component of x is at the addresses its upload's .ids file binds.
    REQUIRE(addresses_of(*x, 0) == read_ids(haze::test::mrp2::input_file(dir, x0, ".ids")));
    REQUIRE(addresses_of(*x, 1) == read_ids(haze::test::mrp2::input_file(dir, x1, ".ids")));

    const auto metadata = binding::OutputMetadata::read(nbom);
    const auto *entry = metadata.find("output:y");
    REQUIRE(entry != nullptr);
    REQUIRE(entry->scaling_factor == kMetadata.scaling_factor);
    REQUIRE(entry->scale_degree == kMetadata.noise_scale_deg);
    REQUIRE(entry->slots == kMetadata.slots);

    free_program(p);
    REQUIRE(hazeDeviceReset() == HAZE_SUCCESS);
    fs::remove_all(dir);
}

TEST_CASE("binding labels: primes at the caller's NTT roots", "[integration]") {
    const std::vector<uint64_t> roots = {other_root(kBase[0]), other_root(kBase[1])};
    const fs::path dir = configure("haze_labels_caller_roots", &roots);
    const Program p = record_program();
    label_inputs(p);
    label_outputs(p);
    REQUIRE(hazeWriteProgram() == HAZE_SUCCESS);

    const auto nbbr = written(dir, ".nbbr");
    REQUIRE_FALSE(nbbr.empty());
    const auto record = binding::BindingRecord::read(nbbr);
    REQUIRE(roots[0] != minimal_root(kBase[0]));
    REQUIRE(root_of(record, kBase[0]) == roots[0]);
    REQUIRE(root_of(record, kBase[1]) == roots[1]);

    free_program(p);
    REQUIRE(hazeDeviceReset() == HAZE_SUCCESS);
    fs::remove_all(dir);
}

TEST_CASE("binding labels: the refusals", "[integration]") {
    const fs::path dir = configure("haze_labels_refusals");
    const Program p = record_program();

    SECTION("null arguments") {
        REQUIRE(hazeLabelInput(nullptr, "input:x", 0) == HAZE_ERROR_INVALID_VALUE);
        REQUIRE(hazeLabelInput(p.c0[0], nullptr, 0) == HAZE_ERROR_INVALID_VALUE);
        REQUIRE(hazeLabelOutput(nullptr, "output:y", 0) == HAZE_ERROR_INVALID_VALUE);
        REQUIRE(hazeLabelOutput(p.y0[0], nullptr, 0) == HAZE_ERROR_INVALID_VALUE);
    }
    SECTION("a label of the other call's kind") {
        REQUIRE(hazeLabelInput(p.c0[0], "output:y", 0) == HAZE_ERROR_INVALID_VALUE);
        REQUIRE(hazeLabelOutput(p.y0[0], "input:x", 0) == HAZE_ERROR_INVALID_VALUE);
        REQUIRE(hazeLabelOutput(p.y0[0], "key:relin", 0) == HAZE_ERROR_INVALID_VALUE);
    }
    SECTION("a label that is not one") {
        REQUIRE(hazeLabelInput(p.c0[0], "x", 0) == HAZE_ERROR_INVALID_VALUE);
        REQUIRE(hazeLabelInput(p.c0[0], "input:a b", 0) == HAZE_ERROR_INVALID_VALUE);
        REQUIRE(hazeLabelInput(p.c0[0], "input:", 0) == HAZE_ERROR_INVALID_VALUE);
        REQUIRE(hazeLabelInput(p.c0[0], "key:galois:x", 0) == HAZE_ERROR_INVALID_VALUE);
    }
    SECTION("a big polynomial past what a record holds") {
        REQUIRE(hazeLabelInput(p.c0[0], "input:x", 65535) == HAZE_ERROR_INVALID_VALUE);
        REQUIRE(hazeLabelInput(p.c0[0], "input:x", 65534) == HAZE_SUCCESS);
    }
    SECTION("an address of no input group, or no pending output") {
        REQUIRE(hazeLabelInput(p.y0[0], "input:x", 0) == HAZE_ERROR_SOURCE_UNAVAILABLE);
        REQUIRE(hazeLabelOutput(p.c0[0], "output:y", 0) == HAZE_ERROR_SOURCE_UNAVAILABLE);
    }
    SECTION("an output not described yet") {
        const std::vector<void *> z = computed(hazeAddMrp, p.c0, p.b0);
        REQUIRE(hazeLabelOutput(z[0], "output:z", 0) == HAZE_ERROR_INVALID_VALUE);
        REQUIRE(hazeSetOutputMetadata(z[0], &kMetadata) == HAZE_SUCCESS);
        REQUIRE(hazeLabelOutput(z[0], "output:z", 0) == HAZE_SUCCESS);
        haze::test::free_all_residues(z);
    }
    SECTION("an output decoded other than its label's other group") {
        hazeOutputMetadata other = kMetadata;
        other.slots = 16;
        REQUIRE(hazeSetOutputMetadata(p.y1[0], &other) == HAZE_SUCCESS);
        REQUIRE(hazeLabelOutput(p.y0[0], "output:y", 0) == HAZE_SUCCESS);
        REQUIRE(hazeLabelOutput(p.y1[0], "output:y", 1) == HAZE_ERROR_INVALID_VALUE);
    }
    SECTION("metadata changed under a label to other than its other group's") {
        label_outputs(p);
        hazeOutputMetadata other = kMetadata;
        other.slots = 16;
        REQUIRE(hazeSetOutputMetadata(p.y1[0], &other) == HAZE_ERROR_INVALID_VALUE);
        REQUIRE(hazeSetOutputMetadata(p.y1[0], &kMetadata) == HAZE_SUCCESS);
    }
    SECTION("an output that is no residue of a known prime") {
        // A copy of a plain upload: no prime was ever declared for its bytes.
        const std::vector<void *> plain = haze::test::allocate_and_h2d_residues(
            {haze::test::make_residue(kBase[0], 41, kRingDim)});
        void *copy = nullptr;
        REQUIRE(hazeMalloc(&copy, kBytes) == HAZE_SUCCESS);
        REQUIRE(hazeMemcpy(copy, plain[0], kBytes, HAZE_MEMCPY_DEVICE_TO_DEVICE) == HAZE_SUCCESS);
        REQUIRE(hazeTagOutput(copy) == HAZE_SUCCESS);
        REQUIRE(hazeSetOutputMetadata(copy, &kMetadata) == HAZE_SUCCESS);
        REQUIRE(hazeLabelOutput(copy, "output:w", 0) == HAZE_ERROR_INVALID_VALUE);
        REQUIRE(hazeFree(copy) == HAZE_SUCCESS);
        haze::test::free_all_residues(plain);
    }

    free_program(p);
    REQUIRE(hazeDeviceReset() == HAZE_SUCCESS);
    fs::remove_all(dir);
}

TEST_CASE("binding labels: a re-upload is another trace input", "[integration]") {
    const fs::path dir = configure("haze_labels_reupload");
    const Program p = record_program();
    const std::string first = input_group_name(p.c0[0]);
    label_inputs(p);
    label_outputs(p);
    // c0's addresses take another upload: another trace input, unlabelled until labelled.
    const auto again = residues(21);
    std::vector<const void *> hosts;
    hosts.reserve(again.size());
    for (const auto &r : again)
        hosts.push_back(r.data());
    REQUIRE(hazeMemcpyMrp(p.c0.data(), hosts.data(), kBytes, HAZE_MEMCPY_HOST_TO_DEVICE,
                          kBase.data(), kBase.size()) == HAZE_SUCCESS);

    SECTION("left unlabelled: input:x keeps the first upload as big polynomial 0") {
        REQUIRE(hazeWriteProgram() == HAZE_SUCCESS);
        const auto nbbr = written(dir, ".nbbr");
        REQUIRE_FALSE(nbbr.empty());
        const auto record = binding::BindingRecord::read(nbbr);
        REQUIRE(addresses_of(*record.find("input:x"), 0) ==
                read_ids(haze::test::mrp2::input_file(dir, first, ".ids")));
    }
    SECTION("labelled the same: big polynomial 0 named twice fails the finalize") {
        REQUIRE(hazeLabelInput(p.c0[0], "input:x", 0) == HAZE_SUCCESS);
        REQUIRE(hazeWriteProgram() == HAZE_ERROR_INVALID_VALUE);
        REQUIRE_FALSE(fs::exists(dir / "fhetch_replay.json"));
        // Nothing was recorded and every label dropped: the next finalize writes the program
        // without them.
        REQUIRE(hazeWriteProgram() == HAZE_SUCCESS);
        require_no_binding_files(dir);
    }

    free_program(p);
    REQUIRE(hazeDeviceReset() == HAZE_SUCCESS);
    fs::remove_all(dir);
}

namespace {

// What a caller can do to a labelled input group or output before the finalize.
enum class Event : std::uint8_t {
    None,
    Free,
    FreeMrp,
    Memset,
    MrpUpload,
    Declare,
    PlainUpload,
    Compute
};

const char *event_name(Event e) {
    switch (e) {
    case Event::None:
        return "nothing";
    case Event::Free:
        return "hazeFree";
    case Event::FreeMrp:
        return "hazeFreeMrp";
    case Event::Memset:
        return "hazeMemset on one residue";
    case Event::MrpUpload:
        return "hazeMemcpyMrp over it";
    case Event::Declare:
        return "hazeDeclareMrp over it";
    case Event::PlainUpload:
        return "a plain hazeMemcpy over one residue";
    case Event::Compute:
        return "a compute stored over it";
    }
    return "?";
}

// Applies `e` to the residues `v`; true when it freed them.
bool apply(Event e, const std::vector<void *> &v, const Program &p) {
    const auto again = residues(31);
    std::vector<const void *> hosts;
    hosts.reserve(again.size());
    for (const auto &r : again)
        hosts.push_back(r.data());
    switch (e) {
    case Event::None:
        return false;
    case Event::Free:
        haze::test::free_all_residues(v);
        return true;
    case Event::FreeMrp:
        REQUIRE(hazeFreeMrp(v.data(), v.size()) == HAZE_SUCCESS);
        return true;
    case Event::Memset:
        REQUIRE(hazeMemset(v[0], 0, kBytes) == HAZE_SUCCESS);
        return false;
    case Event::MrpUpload:
        REQUIRE(hazeMemcpyMrp(v.data(), hosts.data(), kBytes, HAZE_MEMCPY_HOST_TO_DEVICE,
                              kBase.data(), kBase.size()) == HAZE_SUCCESS);
        return false;
    case Event::Declare:
        REQUIRE(hazeDeclareMrp(v.data(), kBytes, kBase.data(), kBase.size()) == HAZE_SUCCESS);
        return false;
    case Event::PlainUpload:
        REQUIRE(hazeMemcpy(v[1], hosts[1], kBytes, HAZE_MEMCPY_HOST_TO_DEVICE) == HAZE_SUCCESS);
        return false;
    case Event::Compute:
        REQUIRE(hazeAddMrp(v.data(), haze::test::to_const(p.c1).data(),
                           haze::test::to_const(p.b0).data(), kBase.data(), kBase.size(),
                           nullptr) == HAZE_SUCCESS);
        return false;
    }
    return false;
}

// The name `query` gives `ptr`, or an empty string when it names none.
std::string name_of(hazeError_t (*query)(const void *, char *, size_t), const void *ptr) {
    std::array<char, 64> name{};
    return query(ptr, name.data(), name.size()) == HAZE_SUCCESS ? std::string(name.data())
                                                                : std::string();
}

} // namespace

// Every event, on each side: an input's label holds, at its upload's trace addresses, whatever
// happens at its addresses. An output's holds while hazeOutputGroupName still names the output;
// once it does not, the finalize fails and drops every label, since the record would lack a big
// polynomial its caller named.
TEST_CASE("binding labels: what a label follows", "[integration]") {
    const auto [event, output, holds] = GENERATE(table<Event, bool, bool>({
        // An input's label follows its trace input, which the program reads all epoch.
        {Event::None, false, true},
        {Event::Free, false, true},
        {Event::FreeMrp, false, true},
        {Event::Memset, false, true},
        {Event::MrpUpload, false, true},
        {Event::Declare, false, true},
        {Event::PlainUpload, false, true},
        {Event::Compute, false, true},
        {Event::None, true, true},
        // An output freed or cleared before the finalize is no output of the program.
        {Event::Free, true, false},
        {Event::FreeMrp, true, false},
        {Event::Memset, true, false},
        // An upload over an MRP output leaves it pending: hazeOutputGroupName still names it.
        {Event::MrpUpload, true, true},
        {Event::Declare, true, true},
        {Event::PlainUpload, true, true},
        {Event::Compute, true, true},
    }));
    const char *const label = output ? "output:z" : "input:w";
    INFO(label << ", then " << event_name(event));

    const fs::path dir = configure("haze_labels_lifecycle");
    const Program p = record_program();
    label_inputs(p);
    label_outputs(p);
    // w, an upload, or z = c0 + b0, described; labelled, then the event.
    const std::vector<void *> v = output
                                      ? computed(hazeAddMrp, p.c0, p.b0)
                                      : haze::test::allocate_and_h2d_residues(residues(30), kBase);
    const auto query = output ? hazeOutputGroupName : hazeInputGroupName;
    if (output) {
        REQUIRE(hazeSetOutputMetadata(v[0], &kMetadata) == HAZE_SUCCESS);
        REQUIRE(hazeLabelOutput(v[0], label, 0) == HAZE_SUCCESS);
    } else {
        REQUIRE(hazeLabelInput(v[0], label, 0) == HAZE_SUCCESS);
    }
    const std::string before = name_of(query, v[0]);
    REQUIRE_FALSE(before.empty());
    const bool freed = apply(event, v, p);
    // An output's contract as the header states it, checked on every residue before the
    // finalize consumes the names.
    if (output) {
        const bool named =
            std::ranges::all_of(v, [&](const void *r) { return name_of(query, r) == before; });
        REQUIRE(named == holds);
    }

    if (!holds) {
        // Nothing recorded, every label dropped: the next finalize writes the program without them.
        REQUIRE(hazeWriteProgram() == HAZE_ERROR_INVALID_VALUE);
        REQUIRE_FALSE(fs::exists(dir / "fhetch_replay.json"));
        REQUIRE(hazeWriteProgram() == HAZE_SUCCESS);
        require_no_binding_files(dir);
    } else {
        REQUIRE(hazeWriteProgram() == HAZE_SUCCESS);
        const auto nbbr = written(dir, ".nbbr");
        const auto nbom = written(dir, ".nbom");
        REQUIRE_FALSE(nbbr.empty());
        REQUIRE_FALSE(nbom.empty());
        const auto record = binding::BindingRecord::read(nbbr);
        REQUIRE(record.find("input:x") != nullptr);
        REQUIRE(record.find("key:relin") != nullptr);
        REQUIRE(record.find("output:y") != nullptr);
        REQUIRE(record.find(label) != nullptr);
        REQUIRE(record.objects.size() == 4U);
        if (output)
            REQUIRE(binding::OutputMetadata::read(nbom).find(label) != nullptr);
        else
            REQUIRE(addresses_of(*record.find(label), 0) ==
                    read_ids(haze::test::mrp2::input_file(dir, before, ".ids")));
    }

    if (!freed)
        haze::test::free_all_residues(v);
    free_program(p);
    REQUIRE(hazeDeviceReset() == HAZE_SUCCESS);
    fs::remove_all(dir);
}

TEST_CASE("binding labels: a label set that cannot make one record fails the finalize",
          "[integration]") {
    const fs::path dir = configure("haze_labels_not_whole");
    Program p = record_program();
    label_inputs(p);

    SECTION("a big polynomial of an object left out") {
        REQUIRE(hazeLabelOutput(p.y0[0], "output:y", 0) == HAZE_SUCCESS);
        REQUIRE(hazeLabelOutput(p.y1[0], "output:y", 2) == HAZE_SUCCESS);
    }
    SECTION("a big polynomial named twice") {
        REQUIRE(hazeLabelOutput(p.y0[0], "output:y", 0) == HAZE_SUCCESS);
        REQUIRE(hazeLabelOutput(p.y1[0], "output:y", 0) == HAZE_SUCCESS);
    }
    SECTION("an input's big polynomial named twice") {
        REQUIRE(hazeLabelInput(p.c1[0], "input:x", 0) == HAZE_SUCCESS);
        label_outputs(p);
    }
    SECTION("one big polynomial of a labelled output freed before the finalize") {
        // y0 is still an output; y1 is none, so output:y has no big polynomial 1.
        label_outputs(p);
        REQUIRE(hazeFreeMrp(p.y1.data(), p.y1.size()) == HAZE_SUCCESS);
        p.y1.clear();
    }
    // Nothing recorded, every label dropped: the next finalize writes the program without them.
    REQUIRE(hazeWriteProgram() == HAZE_ERROR_INVALID_VALUE);
    REQUIRE_FALSE(fs::exists(dir / "fhetch_replay.json"));
    REQUIRE(hazeWriteProgram() == HAZE_SUCCESS);
    require_no_binding_files(dir);

    free_program(p);
    REQUIRE(hazeDeviceReset() == HAZE_SUCCESS);
    fs::remove_all(dir);
}

// What haze cannot see is the recorder's to refuse: the program is written, without the files,
// and the finalize fails.
TEST_CASE("binding labels: a set the recorder refuses fails the finalize", "[integration]") {
    const fs::path dir = configure("haze_labels_recorder_refuses");
    const Program p = record_program();
    label_inputs(p);
    label_outputs(p);
    // c0's upload, as is, also tagged an output and labelled: its limbs under two labels.
    REQUIRE(hazeTagOutput(p.c0[0]) == HAZE_SUCCESS);
    REQUIRE(hazeSetOutputMetadata(p.c0[0], &kMetadata) == HAZE_SUCCESS);
    REQUIRE(hazeLabelOutput(p.c0[0], "output:c", 0) == HAZE_SUCCESS);
    REQUIRE(hazeWriteProgram() == HAZE_ERROR_INVALID_VALUE);
    require_no_binding_files(dir);

    free_program(p);
    REQUIRE(hazeDeviceReset() == HAZE_SUCCESS);
    fs::remove_all(dir);
}

TEST_CASE("binding labels: none outlives its epoch", "[integration]") {
    const fs::path dir = configure("haze_labels_epochs");
    const Program first = record_program();
    label_inputs(first);
    label_outputs(first);
    REQUIRE(hazeWriteProgram() == HAZE_SUCCESS);
    REQUIRE_FALSE(written(dir, ".nbbr").empty());
    // The finalize consumed the outputs and their labels: there is nothing left to label.
    REQUIRE(hazeLabelOutput(first.y0[0], "output:y", 0) == HAZE_ERROR_SOURCE_UNAVAILABLE);

    // The next epoch labels nothing, and its program carries no binding file.
    const Program second = record_program();
    REQUIRE(hazeWriteProgram() == HAZE_SUCCESS);
    require_no_binding_files(dir);

    free_program(first);
    free_program(second);
    REQUIRE(hazeDeviceReset() == HAZE_SUCCESS);
    fs::remove_all(dir);
}

// A caller that labelled its uploads as they came and then meets a value no label can name drops
// them all, the labels of uploads it has freed included; it can label again after.
TEST_CASE("binding labels: hazeDropLabels drops every one", "[integration]") {
    const fs::path dir = configure("haze_labels_dropped");
    Program p = record_program();
    label_inputs(p);
    label_outputs(p);

    SECTION("the program is written without them") {
        REQUIRE(hazeDropLabels() == HAZE_SUCCESS);
        REQUIRE(hazeWriteProgram() == HAZE_SUCCESS);
        require_no_binding_files(dir);
    }
    SECTION("an input's label goes after its upload was freed, and cannot be given again") {
        // Freed and not dropped, x's label is written ("what a label follows").
        const void *const c0 = p.c0[0];
        haze::test::free_all_residues(p.c0);
        haze::test::free_all_residues(p.c1);
        p.c0.clear();
        p.c1.clear();
        REQUIRE(hazeDropLabels() == HAZE_SUCCESS);
        REQUIRE(hazeLabelInput(c0, "input:x", 0) == HAZE_ERROR_SOURCE_UNAVAILABLE);
        REQUIRE(hazeWriteProgram() == HAZE_SUCCESS);
        require_no_binding_files(dir);
    }
    SECTION("the labels given after it are the program's, and the output metadata stays") {
        REQUIRE(hazeDropLabels() == HAZE_SUCCESS);
        // y is not described again: hazeLabelOutput refuses an output with no output metadata.
        label_outputs(p);
        REQUIRE(hazeLabelInput(p.b0[0], "key:relin", 0) == HAZE_SUCCESS);
        REQUIRE(hazeLabelInput(p.a0[0], "key:relin", 1) == HAZE_SUCCESS);
        REQUIRE(hazeWriteProgram() == HAZE_SUCCESS);
        const auto nbbr = written(dir, ".nbbr");
        const auto nbom = written(dir, ".nbom");
        REQUIRE_FALSE(nbbr.empty());
        REQUIRE_FALSE(nbom.empty());
        const auto record = binding::BindingRecord::read(nbbr);
        REQUIRE(record.objects.size() == 2U);
        REQUIRE(record.find("input:x") == nullptr);
        REQUIRE(record.find("key:relin") != nullptr);
        REQUIRE(record.find("output:y") != nullptr);
        REQUIRE(binding::OutputMetadata::read(nbom).find("output:y") != nullptr);
    }

    free_program(p);
    REQUIRE(hazeDeviceReset() == HAZE_SUCCESS);
    fs::remove_all(dir);
}

TEST_CASE("binding labels: hazeDropLabels with none changes nothing", "[integration]") {
    REQUIRE(hazeDeviceReset() == HAZE_SUCCESS);
    REQUIRE(hazeDropLabels() == HAZE_SUCCESS); // before the device is configured
    const fs::path dir = configure("haze_labels_drop_none");
    const Program p = record_program();
    REQUIRE(hazeDropLabels() == HAZE_SUCCESS);
    label_inputs(p);
    label_outputs(p);
    REQUIRE(hazeWriteProgram() == HAZE_SUCCESS);
    const auto nbbr = written(dir, ".nbbr");
    REQUIRE_FALSE(nbbr.empty());
    REQUIRE(binding::BindingRecord::read(nbbr).objects.size() == 3U);

    free_program(p);
    REQUIRE(hazeDeviceReset() == HAZE_SUCCESS);
    fs::remove_all(dir);
}
