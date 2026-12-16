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
// from the Product.//
// hazeSetInputScope: an upload made under HAZE_INPUT_SCOPE_FIXED records its input entry with
// "scope": "fixed", and nothing else in the recorded inputs changes. With the default scope,
// and with HAZE_INPUT_SCOPE_PER_REQUEST set explicitly, the inputs index and every input's
// .bin/.ids are byte-identical to a recording that never calls hazeSetInputScope.
// hazeGetInputScope reads the setting back, so windows can nest: each puts back what it found.

#include "integration_helpers.hpp"

#include <bit>
#include <catch2/catch_message.hpp>
#include <catch2/catch_test_macros.hpp>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <haze/haze.h>
#include <haze/haze_types.h>
#include <haze/replay_bridge.h>
#include <ios>
#include <iterator>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace {

// An enum value no enumerator names, built from raw bits so the compiler sees no constant
// out-of-range conversion (GCC 14 rejects static_cast<hazeInputScope>(7) under -Wconversion).
hazeInputScope scope_from_raw(int raw) {
    static_assert(sizeof(hazeInputScope) == sizeof(int));
    return std::bit_cast<hazeInputScope>(raw);
}

constexpr uint64_t kRingDim = 4096;
constexpr std::size_t kBytes = kRingDim * sizeof(uint64_t);
constexpr uint64_t kQ0 = 576460752303415297ULL;
constexpr uint64_t kQ1 = 576460752303439873ULL;
const std::string kFixed = R"("scope": "fixed")";

std::string slurp(const std::filesystem::path &p) {
    std::ifstream in(p, std::ios::binary);
    REQUIRE(in.good());
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

// The inputs index without its timestamp line (seconds since the epoch, the one field two
// recordings of the same program may legitimately differ in).
std::string without_timestamp(const std::string &doc) {
    std::istringstream in(doc);
    std::string out;
    for (std::string line; std::getline(in, line);) {
        if (line.find("\"timestamp\"") == std::string::npos)
            out += line + "\n";
    }
    return out;
}

// The index with every "scope": "fixed" removed, with the comma that joined it to its entry.
std::string without_scopes(std::string doc) {
    for (std::size_t at = doc.find(kFixed); at != std::string::npos; at = doc.find(kFixed)) {
        const std::size_t comma = doc.rfind(',', at);
        REQUIRE(comma != std::string::npos);
        doc.erase(comma, at + kFixed.size() - comma);
    }
    return doc;
}

// Values of "<key>": "<value>" in document order (the index's names and file names are
// plain, never escaped).
std::vector<std::string> string_values(const std::string &doc, const std::string &key) {
    std::vector<std::string> out;
    const std::string needle = "\"" + key + "\": \"";
    for (std::size_t pos = doc.find(needle); pos != std::string::npos;
         pos = doc.find(needle, pos + 1)) {
        const std::size_t open = pos + needle.size();
        const std::size_t close = doc.find('"', open);
        REQUIRE(close != std::string::npos);
        out.push_back(doc.substr(open, close - open));
    }
    return out;
}

// The names of the entries that carry "scope": "fixed". Entries are flat objects, so the
// braces around a name bound its entry.
std::set<std::string> fixed_names(const std::string &doc) {
    std::set<std::string> out;
    const std::string needle = R"("name": ")";
    for (std::size_t pos = doc.find(needle); pos != std::string::npos;
         pos = doc.find(needle, pos + 1)) {
        const std::size_t open = doc.rfind('{', pos);
        const std::size_t close = doc.find('}', pos);
        REQUIRE(open != std::string::npos);
        REQUIRE(close != std::string::npos);
        if (doc.substr(open, close - open).find(kFixed) == std::string::npos)
            continue;
        const std::size_t start = pos + needle.size();
        out.insert(doc.substr(start, doc.find('"', start) - start));
    }
    return out;
}

std::size_t count_of(const std::string &doc, const std::string &what) {
    std::size_t n = 0;
    for (std::size_t pos = doc.find(what); pos != std::string::npos; pos = doc.find(what, pos + 1))
        ++n;
    return n;
}

void configure(const std::string &program_name, const std::vector<uint64_t> &moduli) {
    REQUIRE(hazeDeviceReset() == HAZE_SUCCESS);
    const hazeFheParams fhe = {
        .ring_dim = kRingDim, .moduli = moduli.data(), .moduli_count = moduli.size()};
    const hazeReplayConfig replay = {.target = "FUNC_SIM",
                                     .program_name = program_name.c_str(),
                                     .program_version = "0.1",
                                     .program_description = "input scope test",
                                     .reduced_noise = 1};
    REQUIRE(hazeConfigureDevice(&fhe, &replay) == HAZE_SUCCESS);
    REQUIRE(hazeReplayBridgeInitCryptoContext(kRingDim, moduli[0]) == HAZE_SUCCESS);
}

std::vector<std::vector<uint64_t>> residues_for(const std::vector<uint64_t> &base, uint64_t seed) {
    std::vector<std::vector<uint64_t>> r(base.size());
    for (std::size_t i = 0; i < base.size(); ++i)
        r[i] = haze::test::make_residue(base[i], seed + i, kRingDim);
    return r;
}

// What a recording's inputs are: its index (timestamp dropped) and the bytes of every
// .bin/.ids it names.
struct RecordedInputs {
    std::string index;
    std::map<std::string, std::string> files;
};

RecordedInputs read_inputs(const std::filesystem::path &dir, const std::string &program_name) {
    RecordedInputs r;
    r.index = without_timestamp(slurp(dir / (program_name + ".inputs.json")));
    for (const std::string &key : {std::string("bin_file"), std::string("ids_file")}) {
        for (const auto &file : string_values(r.index, key))
            r.files[file] = slurp(dir / file);
    }
    REQUIRE_FALSE(r.files.empty());
    return r;
}

enum class Mode : std::uint8_t { NoCall, PerRequest, Fixed };

// Records x + w over two uploaded MRP groups, w uploaded under `mode` and x per-request, and
// returns the recorded inputs plus w's input group name.
std::pair<RecordedInputs, std::string> record_x_plus_w(const std::string &program_name, Mode mode) {
    const std::vector<uint64_t> base = {kQ0, kQ1};
    const std::filesystem::path dir{program_name};
    std::filesystem::remove_all(dir);
    configure(program_name, base);
    if (mode == Mode::Fixed)
        REQUIRE(hazeSetInputScope(HAZE_INPUT_SCOPE_FIXED) == HAZE_SUCCESS);
    if (mode == Mode::PerRequest)
        REQUIRE(hazeSetInputScope(HAZE_INPUT_SCOPE_PER_REQUEST) == HAZE_SUCCESS);
    const auto w = haze::test::allocate_and_h2d_residues(residues_for(base, 0xA100ULL), base);
    if (mode != Mode::NoCall)
        REQUIRE(hazeSetInputScope(HAZE_INPUT_SCOPE_PER_REQUEST) == HAZE_SUCCESS);
    const auto x = haze::test::allocate_and_h2d_residues(residues_for(base, 0xB200ULL), base);
    char w_name[64] = {};
    REQUIRE(hazeInputGroupName(w[0], w_name, sizeof(w_name)) == HAZE_SUCCESS);
    const auto dst = haze::test::allocate_dst_residues(base.size(), kBytes);
    REQUIRE(hazeAddMrp(dst.data(), haze::test::to_const(x).data(), haze::test::to_const(w).data(),
                       base.data(), base.size(), nullptr) == HAZE_SUCCESS);
    for (void *out : dst)
        REQUIRE(hazeTagOutput(out) == HAZE_SUCCESS);
    REQUIRE(hazeWriteProgram() == HAZE_SUCCESS);
    auto inputs = read_inputs(dir, program_name);
    haze::test::free_all_residues(w);
    haze::test::free_all_residues(x);
    haze::test::free_all_residues(dst);
    REQUIRE(hazeDeviceReset() == HAZE_SUCCESS);
    std::filesystem::remove_all(dir);
    return {inputs, std::string(w_name)};
}

// One single-tower epoch reading `src` twice; returns the recorded index.
std::string record_src_plus_src(const std::string &program_name, void *src) {
    void *dst = nullptr;
    REQUIRE(hazeMalloc(&dst, kBytes) == HAZE_SUCCESS);
    REQUIRE(hazeAdd(dst, src, src, 0, nullptr) == HAZE_SUCCESS);
    REQUIRE(hazeTagOutput(dst) == HAZE_SUCCESS);
    REQUIRE(hazeWriteProgram() == HAZE_SUCCESS);
    REQUIRE(hazeFree(dst) == HAZE_SUCCESS);
    return without_timestamp(
        slurp(std::filesystem::path{program_name} / (program_name + ".inputs.json")));
}

} // namespace

TEST_CASE("input scope: the default records exactly what no call records", "[integration]") {
    // Same program name for all three, so the indexes and files compare whole.
    const auto [no_call, no_call_w] = record_x_plus_w("haze_input_scope", Mode::NoCall);
    const auto [per_request, per_request_w] = record_x_plus_w("haze_input_scope", Mode::PerRequest);
    CHECK(count_of(no_call.index, "\"scope\"") == 0);
    CHECK(no_call.index == per_request.index);
    CHECK(no_call.files == per_request.files);
    CHECK(no_call_w == per_request_w);
}

TEST_CASE("input scope: a fixed upload adds \"scope\": \"fixed\" to its entry and nothing else",
          "[integration]") {
    const auto [per_request, per_request_w] = record_x_plus_w("haze_input_scope", Mode::PerRequest);
    const auto [fixed, fixed_w] = record_x_plus_w("haze_input_scope", Mode::Fixed);
    INFO(fixed.index);
    CHECK(fixed_names(fixed.index) == std::set<std::string>{fixed_w});
    CHECK(count_of(fixed.index, "\"scope\"") == 1);
    CHECK(without_scopes(fixed.index) == per_request.index);
    // The words and addresses recorded are the same bytes: only the index says "fixed".
    CHECK(fixed.files == per_request.files);
}

TEST_CASE("input scope: an address keeps its upload's scope across epochs until it is rewritten",
          "[integration]") {
    const std::vector<uint64_t> base = {kQ0};
    const std::string program_name = "haze_input_scope_epochs";
    std::filesystem::remove_all(program_name);
    configure(program_name, base);
    REQUIRE(hazeSetInputScope(HAZE_INPUT_SCOPE_FIXED) == HAZE_SUCCESS);
    const auto src = haze::test::allocate_and_h2d_residues(residues_for(base, 0xC300ULL));
    REQUIRE(hazeSetInputScope(HAZE_INPUT_SCOPE_PER_REQUEST) == HAZE_SUCCESS);

    // The upload's own epoch, and a later one that reads src without re-uploading it.
    const std::string first = record_src_plus_src(program_name, src[0]);
    CHECK(fixed_names(first).size() == 1);
    CHECK(count_of(first, "\"scope\"") == 1);
    const std::string second = record_src_plus_src(program_name, src[0]);
    CHECK(fixed_names(second).size() == 1);
    CHECK(count_of(second, "\"scope\"") == 1);

    // hazeMemset rewrites src: what it holds now is no fixed upload.
    REQUIRE(hazeMemset(src[0], 0, kBytes) == HAZE_SUCCESS);
    const std::string third = record_src_plus_src(program_name, src[0]);
    CHECK(count_of(third, "\"scope\"") == 0);

    haze::test::free_all_residues(src);
    REQUIRE(hazeDeviceReset() == HAZE_SUCCESS);
    std::filesystem::remove_all(program_name);
}

TEST_CASE("input scope: a per-request re-upload drops the fixed scope", "[integration]") {
    const std::vector<uint64_t> base = {kQ0};
    const std::string program_name = "haze_input_scope_reupload";
    std::filesystem::remove_all(program_name);
    configure(program_name, base);
    const auto residues = residues_for(base, 0xD400ULL);
    REQUIRE(hazeSetInputScope(HAZE_INPUT_SCOPE_FIXED) == HAZE_SUCCESS);
    const auto src = haze::test::allocate_and_h2d_residues(residues);
    REQUIRE(hazeSetInputScope(HAZE_INPUT_SCOPE_PER_REQUEST) == HAZE_SUCCESS);
    // An op reads the fixed upload before the re-upload, so both uploads are entries of
    // this epoch's recording (an upload no op reads is not written to the index).
    void *early = nullptr;
    REQUIRE(hazeMalloc(&early, kBytes) == HAZE_SUCCESS);
    REQUIRE(hazeAdd(early, src[0], src[0], 0, nullptr) == HAZE_SUCCESS);
    REQUIRE(hazeTagOutput(early) == HAZE_SUCCESS);
    REQUIRE(hazeMemcpy(src[0], residues[0].data(), kBytes, HAZE_MEMCPY_HOST_TO_DEVICE) ==
            HAZE_SUCCESS);
    // Two entries, the fixed upload's and the per-request one's; src now holds the second,
    // so a later epoch reading src records it per-request.
    const std::string first = record_src_plus_src(program_name, src[0]);
    CHECK(string_values(first, "name").size() == 2);
    CHECK(count_of(first, "\"scope\"") == 1);
    const std::string second = record_src_plus_src(program_name, src[0]);
    CHECK(count_of(second, "\"scope\"") == 0);
    REQUIRE(hazeFree(early) == HAZE_SUCCESS);
    haze::test::free_all_residues(src);
    REQUIRE(hazeDeviceReset() == HAZE_SUCCESS);
    std::filesystem::remove_all(program_name);
}

TEST_CASE("input scope: an unknown value is refused and hazeDeviceReset restores the default",
          "[integration]") {
    const std::vector<uint64_t> base = {kQ0};
    const std::string program_name = "haze_input_scope_reset";
    std::filesystem::remove_all(program_name);
    configure(program_name, base);
    REQUIRE(hazeSetInputScope(HAZE_INPUT_SCOPE_FIXED) == HAZE_SUCCESS);
    CHECK(hazeSetInputScope(scope_from_raw(7)) == HAZE_ERROR_INVALID_VALUE);
    // The refused call left FIXED in place.
    const auto fixed_src = haze::test::allocate_and_h2d_residues(residues_for(base, 0xE500ULL));
    CHECK(count_of(record_src_plus_src(program_name, fixed_src[0]), "\"scope\"") == 1);
    haze::test::free_all_residues(fixed_src);

    configure(program_name, base); // hazeDeviceReset first
    const auto src = haze::test::allocate_and_h2d_residues(residues_for(base, 0xE500ULL));
    CHECK(count_of(record_src_plus_src(program_name, src[0]), "\"scope\"") == 0);
    haze::test::free_all_residues(src);
    REQUIRE(hazeDeviceReset() == HAZE_SUCCESS);
    std::filesystem::remove_all(program_name);
}

namespace {

hazeInputScope current_scope() {
    hazeInputScope scope = scope_from_raw(7);
    REQUIRE(hazeGetInputScope(&scope) == HAZE_SUCCESS);
    return scope;
}

// A window as a library opens one: note the scope, set `scope`, upload, put the noted one back.
std::vector<void *> upload_in_window(hazeInputScope scope, const std::vector<uint64_t> &base,
                                     uint64_t seed) {
    const hazeInputScope saved = current_scope();
    REQUIRE(hazeSetInputScope(scope) == HAZE_SUCCESS);
    auto ptrs = haze::test::allocate_and_h2d_residues(residues_for(base, seed));
    REQUIRE(hazeSetInputScope(saved) == HAZE_SUCCESS);
    return ptrs;
}

} // namespace

TEST_CASE("input scope: hazeGetInputScope reads back the setting", "[integration]") {
    const std::vector<uint64_t> base = {kQ0};
    const std::string program_name = "haze_input_scope_get";
    std::filesystem::remove_all(program_name);
    configure(program_name, base); // hazeDeviceReset first
    CHECK(current_scope() == HAZE_INPUT_SCOPE_PER_REQUEST);
    CHECK(hazeGetInputScope(nullptr) == HAZE_ERROR_INVALID_VALUE);
    REQUIRE(hazeSetInputScope(HAZE_INPUT_SCOPE_FIXED) == HAZE_SUCCESS);
    CHECK(current_scope() == HAZE_INPUT_SCOPE_FIXED);
    // A refused value leaves the setting, and so the getter, as it was.
    CHECK(hazeSetInputScope(scope_from_raw(7)) == HAZE_ERROR_INVALID_VALUE);
    CHECK(current_scope() == HAZE_INPUT_SCOPE_FIXED);
    REQUIRE(hazeSetInputScope(HAZE_INPUT_SCOPE_PER_REQUEST) == HAZE_SUCCESS);
    CHECK(current_scope() == HAZE_INPUT_SCOPE_PER_REQUEST);
    REQUIRE(hazeSetInputScope(HAZE_INPUT_SCOPE_FIXED) == HAZE_SUCCESS);
    REQUIRE(hazeDeviceReset() == HAZE_SUCCESS);
    CHECK(current_scope() == HAZE_INPUT_SCOPE_PER_REQUEST);
    std::filesystem::remove_all(program_name);
}

TEST_CASE("input scope: nested windows put back the scope they found", "[integration]") {
    const std::vector<uint64_t> base = {kQ0};
    const std::string program_name = "haze_input_scope_nested";
    std::filesystem::remove_all(program_name);
    configure(program_name, base);

    // An inner fixed window inside an outer fixed one leaves the outer one open: the upload
    // made after the inner window closes is still fixed.
    REQUIRE(hazeSetInputScope(HAZE_INPUT_SCOPE_FIXED) == HAZE_SUCCESS);
    const auto inner = upload_in_window(HAZE_INPUT_SCOPE_FIXED, base, 0xF600ULL);
    CHECK(current_scope() == HAZE_INPUT_SCOPE_FIXED);
    const auto after_inner = haze::test::allocate_and_h2d_residues(residues_for(base, 0xF700ULL));
    // A per-request window inside the fixed one: its upload is per-request, the outer window
    // is fixed again after it.
    const auto per_request = upload_in_window(HAZE_INPUT_SCOPE_PER_REQUEST, base, 0xF800ULL);
    CHECK(current_scope() == HAZE_INPUT_SCOPE_FIXED);
    REQUIRE(hazeSetInputScope(HAZE_INPUT_SCOPE_PER_REQUEST) == HAZE_SUCCESS);
    // A fixed window with no outer window closes back to per-request.
    const auto alone = upload_in_window(HAZE_INPUT_SCOPE_FIXED, base, 0xF900ULL);
    CHECK(current_scope() == HAZE_INPUT_SCOPE_PER_REQUEST);
    const auto after_alone = haze::test::allocate_and_h2d_residues(residues_for(base, 0xFA00ULL));

    CHECK(count_of(record_src_plus_src(program_name, inner[0]), "\"scope\"") == 1);
    CHECK(count_of(record_src_plus_src(program_name, after_inner[0]), "\"scope\"") == 1);
    CHECK(count_of(record_src_plus_src(program_name, per_request[0]), "\"scope\"") == 0);
    CHECK(count_of(record_src_plus_src(program_name, alone[0]), "\"scope\"") == 1);
    CHECK(count_of(record_src_plus_src(program_name, after_alone[0]), "\"scope\"") == 0);

    haze::test::free_all_residues(inner);
    haze::test::free_all_residues(after_inner);
    haze::test::free_all_residues(per_request);
    haze::test::free_all_residues(alone);
    haze::test::free_all_residues(after_alone);
    REQUIRE(hazeDeviceReset() == HAZE_SUCCESS);
    std::filesystem::remove_all(program_name);
}
