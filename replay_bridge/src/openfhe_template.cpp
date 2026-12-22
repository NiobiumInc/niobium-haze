// Copyright (C) 2026, All rights reserved by Niobium Microsystems.
// The contents of this file and all related materials provided herein (the
// "Product") may not be used except pursuant to a separate written
// agreement signed by a duly authorized officer of Niobium Microsystems,
// Inc. (a "License Agreement").
//
// haze_replay_bridge implementation: synthesize the CryptoContext, per-input
// .bin files, and per-output templates the replay path consumes. Stateless —
// the post-recording hook's state lives lexically inside its lambda; setup
// runs outside any lock, on_post_recording runs under EpochState::mutex_.

#include "ciphertext-ser.h"
#include "common/errors.hpp" // set_error — bridge entries feed hazeGetLastError too
#include "common/log.hpp"
#include "core/backend.hpp" // haze::backend().ensure_initialized — one shared vendor bring-up
#include "core/config.hpp"  // haze::config_finalized — require the frozen config before bootstrap
#include "core/input_spill.hpp"     // haze::input_spill() — flush-time reader of spilled residues
#include "core/output_metadata.hpp" // haze::output_metadata() — what each output is decoded with
#include "cryptocontext-ser.h"
#include "key/key-ser.h"
#include "openfhe.h"
#include "scheme/ckksrns/ckksrns-ser.h"

#include <algorithm>
#include <atomic>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <filesystem>
#include <functional>
#include <haze/haze_types.h>
#include <haze/replay_bridge.h>
#include <map>
#include <memory>
#include <niobium/compiler.h>
#include <niobium/fhetch_api.h>
#include <sstream>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility> // std::move, std::unreachable (C++23)
#include <vector>

// libnbfhetch internal helpers forward-declared here so cereal polymorphic-type
// registrations resolve in libnbfhetch's TU (inlining throws on macOS).
namespace niobium::detail {

// Serialize a CT shell to ciphertext_templates/<name>.template for the
// replay path to fill and re-serialize as serialized_probes/<name>.ct.
bool write_ciphertext_template(const std::string &name,
                               const lbcrypto::Ciphertext<lbcrypto::DCRTPoly> &ct);

// Serialize a populated CT as the {.bin, .ids} pair fhetch_driver expects
// for an input named `name`.
bool write_ciphertext_input_bin(const std::string &name,
                                const lbcrypto::Ciphertext<lbcrypto::DCRTPoly> &ct,
                                const std::vector<uint64_t> &addr_ids);

// The {.ids, empty .bin} pair of an input declared without its words.
bool write_declared_input(const std::string &name, const std::vector<uint64_t> &addr_ids);

// Iterate every distinct fhetch::tag_input record (shape, addr_ids, values).
void for_each_captured_input(const std::function<void(const niobium::CapturedInputRecord &)> &cb);

// Iterate every captured output; shape.kind picks the CT geometry.
void for_each_captured_output(
    const std::function<void(const std::string &, const niobium::CapturedShape &)> &cb);

} // namespace niobium::detail

namespace {

namespace fs = std::filesystem;
using DCRTPoly = lbcrypto::DCRTPoly;

// fhetch's copy sentinel (trace_writer.h TraceWriter::COPY_MODULUS_VALUE, not
// exported by any public header — keep in sync); tags an address touched only by
// modulus-less copy ops, so it describes no real modulus.
constexpr uint64_t kCopyModulus = 0xFFFFFFFFFFFFFFFFULL;

// Granular failure variants for diagnostics; the C ABI collapses them.
enum class BridgeError : uint8_t {
    InvalidModulus,
    OpenFheUnavailable,
};

// Flag the post-recording hook sets on any per-record failure; haze
// drains it via hazeReplayBridgeTakeHookHadError after stop_recording.
std::atomic<bool> &hook_had_error_flag() noexcept {
    static std::atomic<bool> flag{false};
    return flag;
}

void log_hook_error(const std::string &body) noexcept {
    haze::log_error("replay_bridge", body);
    hook_had_error_flag().store(true, std::memory_order_relaxed);
}

// Just the CC and its ring_dim; moduli come from the captured shape at
// hook time, picked primes are read off the CC when needed.
struct Context {
    uint64_t ring_dim = 0;
    lbcrypto::CryptoContext<DCRTPoly> cc;
};

// Pure builder: moduli.size()==1 yields a depth-0 single-tower CC, >1 yields
// a depth-(N-1) chain with one tower per residue.
std::expected<Context, BridgeError> build_context(uint64_t ring_dim,
                                                  const std::vector<uint64_t> &moduli) {
    using namespace lbcrypto;
    if (moduli.empty())
        return std::unexpected(BridgeError::InvalidModulus);

    CCParams<CryptoContextCKKSRNS> p;
    p.SetSecurityLevel(HEStd_NotSet); // toy: ring_dim is user-chosen
    p.SetRingDim(static_cast<uint32_t>(ring_dim));
    p.SetMultiplicativeDepth(static_cast<uint32_t>(moduli.size() - 1));
    // Bit-widths only need to satisfy PreviousPrime for this ring_dim (actual
    // primes are overwritten from the trace at reconstruct); use max width for
    // wide-chain headroom.
    auto max_bits = static_cast<uint32_t>(std::bit_width(moduli.front()));
    for (size_t i = 1; i < moduli.size(); ++i)
        max_bits = std::max(max_bits, static_cast<uint32_t>(std::bit_width(moduli[i])));
    p.SetFirstModSize(max_bits);
    p.SetScalingModSize(max_bits - 1);

    auto cc = GenCryptoContext(p);
    if (!cc)
        return std::unexpected(BridgeError::OpenFheUnavailable);
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);

    auto element_params = cc->GetCryptoParameters()->GetElementParams();
    if (!element_params || element_params->GetParams().empty())
        return std::unexpected(BridgeError::OpenFheUnavailable);

    return Context{.ring_dim = ring_dim, .cc = std::move(cc)};
}

// Collapse BridgeError to the coarser C-ABI surface.
hazeError_t to_haze_error(BridgeError e) {
    switch (e) {
    case BridgeError::InvalidModulus:
        return HAZE_ERROR_INVALID_VALUE;
    case BridgeError::OpenFheUnavailable:
        return HAZE_ERROR_INTERNAL;
    }
    return HAZE_ERROR_INTERNAL;
}

// Drop trailing towers from `dcrt` to exactly `target` (load-bearing for the
// deep-CC synthesize path); throws if the CC chain is too shallow.
void trim_towers_to(lbcrypto::DCRTPoly &dcrt, size_t target) {
    auto current = dcrt.GetAllElements().size();
    if (current < target) {
        std::ostringstream body;
        body << "trim_towers_to: CC chain has " << current << " towers, need " << target;
        throw std::runtime_error(body.str());
    }
    if (current > target)
        dcrt.DropLastElements(current - target);
}

// Build a K-element CT shell sized by the CC's full chain (synthesize_* trims per
// output); no Encrypt, no keys.
lbcrypto::Ciphertext<DCRTPoly> empty_ct_shell(const Context &ctx, size_t k_count = 1) {
    auto element_params = ctx.cc->GetCryptoParameters()->GetElementParams();
    std::vector<DCRTPoly> elements;
    elements.reserve(k_count);
    for (size_t i = 0; i < k_count; ++i)
        elements.emplace_back(element_params, Format::EVALUATION, /*initializeElementToZero=*/true);
    auto ct = std::make_shared<lbcrypto::CiphertextImpl<DCRTPoly>>(ctx.cc, /*id=*/std::string{},
                                                                   lbcrypto::CKKS_PACKED_ENCODING);
    ct->SetElements(std::move(elements));
    return ct;
}

// Fill NativePoly `np` with `values`; throws on a ring-dim mismatch. Callers sit
// inside on_post_recording's per-record try/catch, which reports it through
// log_hook_error; its own length guard checks only the first residue, so this
// throw is what covers towers 1..N-1 of an MRP input.
void fill_native_poly(lbcrypto::NativePoly &np, const std::vector<uint64_t> &values,
                      const std::string &diag) {
    size_t n = np.GetParams()->GetRingDimension();
    if (values.size() != n) {
        std::ostringstream body;
        body << diag << ": values.size()=" << values.size() << " != ring_dim=" << n;
        throw std::runtime_error(body.str());
    }
    lbcrypto::NativeVector nv(n, lbcrypto::NativeInteger(np.GetModulus()));
    for (size_t i = 0; i < n; ++i)
        nv[i] = lbcrypto::NativeInteger(values[i]);
    np.SetValues(nv, np.GetFormat());
}

// Re-base tower `t` to the exact trace modulus `q` (GenCryptoContext only emits
// bit-width-approximate primes); no-op for the COPY sentinel/0 or a tower
// already at `q`. Done on a zero tower before fill, so values land under the
// right modulus with no wrap against a smaller scaffold prime.
void switch_tower_modulus(lbcrypto::DCRTPoly &elem, size_t t, uint64_t q, uint32_t corder) {
    if (q == 0 || q == kCopyModulus)
        return;
    if (elem.GetAllElements()[t].GetModulus().ConvertToInt() == q)
        return;
    // [[clang::suppress]]: ubintnat.h divide-by-zero / shift-overflow false
    // positives reached via RootOfUnity; q is guarded non-zero/non-sentinel above.
    [[clang::suppress]] const auto root =
        lbcrypto::RootOfUnity<lbcrypto::NativeInteger>(corder, lbcrypto::NativeInteger(q));
    elem.SwitchModulusAtIndex(t, DCRTPoly::Integer(q), DCRTPoly::Integer(root.ConvertToInt()));
}

// SRP: 1-element / 1-tower CT; empty `values` produces a template. `modulus`
// (kCopyModulus = unknown) is the trace prime the tower is re-based to.
lbcrypto::Ciphertext<DCRTPoly> synthesize_haze_ciphertext(const Context &ctx, uint64_t modulus,
                                                          const std::vector<uint64_t> &values) {
    auto ct = empty_ct_shell(ctx, /*k_count=*/1);
    auto &dcrt = ct->GetElements()[0];
    trim_towers_to(dcrt, 1);
    switch_tower_modulus(dcrt, 0, modulus, static_cast<uint32_t>(2 * ctx.ring_dim));
    if (values.empty())
        return ct; // template
    fill_native_poly(dcrt.GetAllElements()[0], values, "synthesize_haze_ciphertext");
    return ct;
}

// MRP: 1-element / N-tower CT; empty per_residue_values produces a template
// whose tower moduli reconstruct_probes overwrites from the trace.
lbcrypto::Ciphertext<DCRTPoly>
synthesize_haze_mrp_ciphertext(const Context &ctx, const std::vector<uint64_t> &moduli,
                               const std::vector<std::vector<uint64_t>> &per_residue_values) {
    auto ct = empty_ct_shell(ctx, /*k_count=*/1);
    auto &dcrt = ct->GetElements()[0];
    trim_towers_to(dcrt, moduli.size());
    const auto corder = static_cast<uint32_t>(2 * ctx.ring_dim);
    for (size_t i = 0; i < moduli.size(); ++i)
        switch_tower_modulus(dcrt, i, moduli[i], corder);
    if (per_residue_values.empty())
        return ct; // template — towers already at the trace moduli.
    if (per_residue_values.size() != moduli.size()) {
        std::ostringstream body;
        body << "synthesize_haze_mrp_ciphertext: per_residue_values.size()="
             << per_residue_values.size() << " != moduli.size()=" << moduli.size();
        throw std::runtime_error(body.str());
    }
    auto &towers = dcrt.GetAllElements();
    for (size_t i = 0; i < towers.size(); ++i) {
        fill_native_poly(towers[i], per_residue_values[i],
                         "synthesize_haze_mrp_ciphertext[tower " + std::to_string(i) + "]");
    }
    return ct;
}

// SRPArray/MRPArray: K-element CT; rejects heterogeneous per-element bases
// (would need multi-CC stitching OpenFHE doesn't support).
lbcrypto::Ciphertext<DCRTPoly> synthesize_haze_array_ciphertext(
    const Context &ctx, const std::vector<std::vector<uint64_t>> &per_element_moduli,
    const std::vector<std::vector<std::vector<uint64_t>>> &per_element_values) {
    if (per_element_moduli.empty())
        throw std::runtime_error("synthesize_haze_array_ciphertext: empty per_element_moduli");
    for (size_t k = 1; k < per_element_moduli.size(); ++k) {
        if (per_element_moduli[k] != per_element_moduli[0]) {
            std::ostringstream body;
            body << "synthesize_haze_array_ciphertext: heterogeneous "
                    "per_element_moduli not yet implemented (element[0].size()="
                 << per_element_moduli[0].size() << ", element[" << k
                 << "].size()=" << per_element_moduli[k].size() << ")";
            throw std::runtime_error(body.str());
        }
    }
    const auto &shared_moduli = per_element_moduli[0];
    const size_t k_count = per_element_moduli.size();

    auto ct = empty_ct_shell(ctx, k_count);
    const auto corder = static_cast<uint32_t>(2 * ctx.ring_dim);
    for (auto &dcrt : ct->GetElements()) {
        trim_towers_to(dcrt, shared_moduli.size());
        for (size_t i = 0; i < shared_moduli.size(); ++i)
            switch_tower_modulus(dcrt, i, shared_moduli[i], corder);
    }
    if (per_element_values.empty())
        return ct; // template path: K-element shell at trace moduli, zeros in each tower
    if (per_element_values.size() != k_count) {
        std::ostringstream body;
        body << "synthesize_haze_array_ciphertext: per_element_values.size()="
             << per_element_values.size() << " != per_element_moduli.size()=" << k_count;
        throw std::runtime_error(body.str());
    }
    auto &els = ct->GetElements();
    for (size_t k = 0; k < els.size(); ++k) {
        const auto &row = per_element_values[k];
        if (row.size() != shared_moduli.size()) {
            std::ostringstream body;
            body << "synthesize_haze_array_ciphertext: element " << k << " has " << row.size()
                 << " residues, expected " << shared_moduli.size();
            throw std::runtime_error(body.str());
        }
        auto &towers = els[k].GetAllElements();
        for (size_t i = 0; i < towers.size(); ++i) {
            fill_native_poly(towers[i], row[i],
                             "synthesize_haze_array_ciphertext[elem " + std::to_string(k) +
                                 ", tower " + std::to_string(i) + "]");
        }
    }
    return ct;
}

// Reshape flat per-residue values into per-element rows using
// per_element_moduli sizes as boundaries.
std::vector<std::vector<std::vector<uint64_t>>>
slice_array_values(const std::vector<std::vector<uint64_t>> &per_residue_values,
                   const std::vector<std::vector<uint64_t>> &per_element_moduli) {
    std::size_t expected = 0;
    for (const auto &m : per_element_moduli)
        expected += m.size();
    if (per_residue_values.size() != expected) {
        std::ostringstream body;
        body << "slice_array_values: per_residue_values.size()=" << per_residue_values.size()
             << " != sum of per_element_moduli sizes (" << expected << ")";
        throw std::runtime_error(body.str());
    }
    std::vector<std::vector<std::vector<uint64_t>>> out;
    out.reserve(per_element_moduli.size());
    size_t cursor = 0;
    for (const auto &elem_moduli : per_element_moduli) {
        std::vector<std::vector<uint64_t>> row;
        row.reserve(elem_moduli.size());
        for (size_t i = 0; i < elem_moduli.size(); ++i) {
            row.push_back(per_residue_values[cursor]);
            ++cursor;
        }
        out.push_back(std::move(row));
    }
    return out;
}

// Marks every DCRTPoly and tower as coefficient form without transforming the values, which
// SetFormat would do.
void relabel_coefficient(lbcrypto::CiphertextImpl<DCRTPoly> &ct) {
    for (auto &dcrt : ct.GetElements()) {
        dcrt.OverrideFormat(Format::COEFFICIENT);
        for (auto &tower : dcrt.GetAllElements())
            tower.OverrideFormat(Format::COEFFICIENT);
    }
}

// Dispatch on shape.kind; empty per_residue_values yields a template.
lbcrypto::Ciphertext<DCRTPoly>
synthesize_for_shape(const Context &ctx, const niobium::CapturedShape &shape,
                     const std::vector<std::vector<uint64_t>> &per_residue_values) {
    switch (shape.kind) {
    case niobium::CapturedKind::SRP: {
        // SRP shape carries one element with one modulus; kCopyModulus when
        // the address was never modulus-bound (raw opaque buffer).
        const uint64_t modulus =
            (shape.per_element_moduli.empty() || shape.per_element_moduli.front().empty())
                ? kCopyModulus
                : shape.per_element_moduli.front().front();
        return synthesize_haze_ciphertext(ctx, modulus,
                                          per_residue_values.empty() ? std::vector<uint64_t>{}
                                                                     : per_residue_values.front());
    }
    case niobium::CapturedKind::MRP:
        return synthesize_haze_mrp_ciphertext(ctx, shape.per_element_moduli.front(),
                                              per_residue_values);
    case niobium::CapturedKind::SRPArray:
    case niobium::CapturedKind::MRPArray:
        return synthesize_haze_array_ciphertext(
            ctx, shape.per_element_moduli,
            per_residue_values.empty()
                ? std::vector<std::vector<std::vector<uint64_t>>>{}
                : slice_array_values(per_residue_values, shape.per_element_moduli));
    }
    std::unreachable();
}

// State captured into the post-recording hook lambda by Init; freed when the
// next install replaces it or compiler().reset() is called.
struct HookCtx {
    uint64_t ring_dim;
    Context primary;
};

// Pick the CC for a shape, deduping per-shape builds via `local_cache` (alive
// only during one hook call); heterogeneous arrays log and return nullptr.
const Context *context_for_shape(const HookCtx &hctx,
                                 std::map<std::vector<uint64_t>, Context> &local_cache,
                                 const niobium::CapturedShape &shape) {
    if (shape.per_element_moduli.empty())
        return &hctx.primary;
    const auto &moduli = shape.per_element_moduli.front();
    if (moduli.empty())
        return &hctx.primary;
    // A 0 or COPY_MODULUS sentinel carries no real modulus (primes filled from
    // the trace at reconstruct), so route to the primary CC — a per-shape context
    // from the sentinel yields bit_width 64 and an out-of-range scalingModSize.
    for (auto q : moduli) {
        if (q == 0 || q == kCopyModulus)
            return &hctx.primary;
    }
    // Mirrors the heterogeneity check in synthesize_haze_array_ciphertext.
    if (shape.kind == niobium::CapturedKind::SRPArray ||
        shape.kind == niobium::CapturedKind::MRPArray) {
        for (size_t k = 1; k < shape.per_element_moduli.size(); ++k) {
            if (shape.per_element_moduli[k] != moduli) {
                std::ostringstream body;
                body << "context_for_shape: heterogeneous per_element_moduli "
                        "(element[0].size()="
                     << moduli.size() << ", element[" << k
                     << "].size()=" << shape.per_element_moduli[k].size()
                     << ") — array synthesis with non-uniform bases is not yet implemented";
                log_hook_error(body.str());
                return nullptr;
            }
        }
    }
    auto it = local_cache.find(moduli);
    if (it != local_cache.end())
        return &it->second;
    auto built = build_context(hctx.ring_dim, moduli);
    if (!built) {
        std::ostringstream body;
        body << "context_for_shape: failed to build CC for ring_dim=" << hctx.ring_dim
             << " (BridgeError=" << static_cast<int>(built.error()) << ")";
        log_hook_error(body.str());
        return nullptr;
    }
    auto [ins, _] = local_cache.emplace(moduli, std::move(*built));
    return &ins->second;
}

// Core artifact-synthesis hook (the sole path the replay depends on): runs
// between stop_recording and reconstruct to produce the OpenFHE artifacts the
// replay path needs; local_cache is per-call.
void on_post_recording(const HookCtx &hctx) {
    std::map<std::vector<uint64_t>, Context> local_cache;

    niobium::detail::for_each_captured_input([&](const niobium::CapturedInputRecord &rec) {
        // Keys aren't shape-tagged yet (Tier 2 / FIDESlib).
        if (rec.name == "evalmult_key" || rec.name == "automorphism_key")
            return;
        try {
            const auto *ctx = context_for_shape(hctx, local_cache, rec.shape);
            if (ctx == nullptr) {
                log_hook_error("input '" + rec.name + "': no CC available for shape");
                return;
            }
            // A declared input (hazeDeclareMrp) has no words: its addresses only.
            if (haze::input_spill().declared(rec.name)) {
                if (!niobium::detail::write_declared_input(rec.name, rec.addr_ids))
                    log_hook_error("write_declared_input failed for '" + rec.name + "'");
                return;
            }
            // Every non-key input is tagged (and its residues spilled) at H2D or op-time
            // promotion, so read_named() is unconditional; a miss fails the flush loudly
            // rather than falling back to some other source. Read, not taken: the upload
            // files are written from the same snapshots after the recorder stops.
            auto spilled = haze::input_spill().read_named(rec.name);
            if (!spilled) {
                std::ostringstream body;
                body << "input '" << rec.name << "': spill read failed (HazeInternalError="
                     << static_cast<int>(spilled.error()) << ")";
                log_hook_error(body.str());
                return;
            }
            if (spilled->residues.size() != rec.addr_ids.size()) {
                std::ostringstream body;
                body << "input '" << rec.name << "': spilled residue count "
                     << spilled->residues.size() << " != addr_ids count " << rec.addr_ids.size();
                log_hook_error(body.str());
                return;
            }
            if (spilled->residues.front().size() != hctx.ring_dim) {
                // Reports a tower-0 mismatch before any CC work; fill_native_poly
                // throws for the other towers.
                std::ostringstream body;
                body << "input '" << rec.name << "': spilled residue length "
                     << spilled->residues.front().size() << " != ring_dim " << hctx.ring_dim;
                log_hook_error(body.str());
                return;
            }
            // synthesize_for_shape rebases towers to the trace primes, so the
            // .bin carries the exact moduli (see switch_tower_modulus).
            auto ct = synthesize_for_shape(*ctx, rec.shape, spilled->residues);
            if (spilled->format == niobium::fhetch::Format::Coefficient)
                relabel_coefficient(*ct);
            if (!niobium::detail::write_ciphertext_input_bin(rec.name, ct, rec.addr_ids)) {
                log_hook_error("write_ciphertext_input_bin failed for '" + rec.name + "'");
            }
        } catch (const std::exception &e) {
            log_hook_error("input bin synthesis for '" + rec.name + "' threw: " + e.what());
        }
    });

    niobium::detail::for_each_captured_output(
        [&](const std::string &name, const niobium::CapturedShape &shape) {
            try {
                const auto *ctx = context_for_shape(hctx, local_cache, shape);
                if (ctx == nullptr) {
                    log_hook_error("output '" + name + "': no CC available for shape");
                    return;
                }
                // Template towers carry the trace moduli from synthesize, so
                // the driver's SetValues matches with no post-hoc install.
                auto ct = synthesize_for_shape(*ctx, shape, /*per_residue_values=*/{});
                // What the caller said it is decoded with (hazeSetOutputMetadata), so the
                // ciphertext a replay fills from this template decrypts and decodes; without it,
                // the synthesized context's defaults.
                if (const auto metadata = haze::output_metadata().find(name)) {
                    ct->SetScalingFactor(metadata->scaling_factor);
                    ct->SetNoiseScaleDeg(metadata->noise_scale_deg);
                    ct->SetSlots(metadata->slots);
                }
                if (!niobium::detail::write_ciphertext_template(name, ct)) {
                    log_hook_error("write_ciphertext_template failed for '" + name + "'");
                }
            } catch (const std::exception &e) {
                log_hook_error("template synthesis for '" + name + "' threw: " + e.what());
            }
        });
}

// Install the post-recording hook, moving `hctx` into the lambda closure;
// clears the bootstrap-precompute hook haze never uses.
void install_post_recording_hook(HookCtx hctx) {
    niobium::compiler().set_auto_capture_at_stop(nullptr);
    niobium::compiler().set_post_recording_hook([hctx = std::move(hctx)]() noexcept {
        try {
            on_post_recording(hctx);
        } catch (const std::exception &e) {
            log_hook_error(std::string{"post_recording_hook threw: "} + e.what());
        } catch (...) {
            log_hook_error("post_recording_hook threw (unknown)");
        }
    });
}

} // namespace

namespace {

// Drop any artifacts a previous epoch left in this program directory. Called when a recording is
// about to begin, not when one ends: stale template/probe names pollute the NEXT epoch's MRP
// lookups, so the moment that matters is before fresh ones are written. Clearing at teardown
// instead would dismantle a project hazeWriteProgram() had just published.
//
// Best-effort: its caller proceeds regardless, so its diagnostics are warnings.
void clear_stale_replay_artifacts() noexcept {
    fs::path program_dir;
    try {
        program_dir = niobium::compiler().get_program_directory();
    } catch (...) {
        return;
    }
    if (program_dir.empty())
        return;

    try {
        for (const auto *sub : {"serialized_probes", "ciphertext_templates"}) {
            std::error_code ec;
            fs::remove_all(program_dir / sub, ec);
            if (ec) {
                std::ostringstream body;
                body << "clear_stale_replay_artifacts: remove_all('" << (program_dir / sub).string()
                     << "') failed: " << ec.message();
                haze::log_warning("replay_bridge", body.str());
            }
        }
    } catch (const std::exception &e) {
        haze::log_warning("replay_bridge",
                          std::string{"clear_stale_replay_artifacts threw: "} + e.what());
    } catch (...) {
        haze::log_warning("replay_bridge", "clear_stale_replay_artifacts threw (unknown)");
    }
}

} // namespace

extern "C" hazeError_t hazeReplayBridgeInitCryptoContext(uint64_t ring_dim,
                                                         uint64_t desired_modulus) noexcept {
    // Configuration must be finalized (hazeConfigureDevice) first; this pre-init
    // reads the frozen replay config, never the builder.
    if (!haze::config_finalized())
        return set_error(HAZE_ERROR_CONFIGERR);

    try {
        // Single shared bring-up: whichever of this pre-init or the first compute
        // runs first initializes the compiler exactly once (with the real target /
        // program info / pinned directory / format flags); the other fast-paths on
        // the initialized flag. Needed here so a compute-free flush still replays
        // against the configured target and cryptocontext.dat lands in the trace's
        // program directory.
        if (auto init = haze::backend().ensure_initialized(); !init)
            return set_error(haze::to_public_error(init.error()));

        // The program directory is pinned by ensure_initialized above, so this is the first
        // point where a previous epoch's artifacts are both locatable and known to be stale.
        clear_stale_replay_artifacts();

        auto built = build_context(ring_dim, {desired_modulus});
        if (!built)
            return set_error(to_haze_error(built.error()));

        niobium::compiler().capture_crypto_context(built->cc);

        install_post_recording_hook(HookCtx{
            .ring_dim = ring_dim,
            .primary = std::move(*built),
        });
        return HAZE_SUCCESS;
    } catch (const std::exception &e) {
        haze::log_error("replay_bridge", std::string{"init threw: "} + e.what());
        return set_error(HAZE_ERROR_INTERNAL);
    } catch (...) {
        return set_error(HAZE_ERROR_INTERNAL);
    }
}

extern "C" void hazeReplayBridgeReset() noexcept {
    // The artifact directories are deliberately NOT cleared here. hazeWriteProgram() promises a
    // complete project on disk for replay elsewhere, and teardown running after it would delete
    // two directories of the project it was asked to produce. The stale-file hygiene this used to
    // provide now happens at hazeReplayBridgeInitCryptoContext, i.e. before a recording writes
    // fresh artifacts, which is the moment the staleness actually matters.
    hook_had_error_flag().store(false, std::memory_order_relaxed);
    // Every context this library's OpenFHE builds is registered in CryptoContextFactory for the
    // life of the process: the init's scaffold and one per input shape the hook synthesizes.
    // Releasing the registrations frees the per-shape contexts and the tables OpenFHE caches beside
    // them. The scaffold stays alive while the installed hook and libnbfhetch's captured context
    // hold it, so the hook keeps working; the next init replaces both. This void call has no
    // failure channel, so a throw is only a warning.
    try {
        lbcrypto::CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();
    } catch (const std::exception &e) {
        haze::log_warning("replay_bridge", std::string{"reset threw: "} + e.what());
    } catch (...) {
        haze::log_warning("replay_bridge", "reset threw (unknown)");
    }
}

extern "C" int hazeReplayBridgeTakeHookHadError() noexcept {
    return hook_had_error_flag().exchange(false, std::memory_order_relaxed) ? 1 : 0;
}

// fhetch::result() overloads — read serialized_probes/<name>.ct back as fhetch
// types; default visibility so libhaze resolves them out of the bridge.

#define NIOBIUM_FHETCH_RESULT_API __attribute__((visibility("default")))

namespace niobium::fhetch {

namespace {

// Convert OpenFHE's global ::Format to fhetch::Format.
inline Format openfhe_to_fhetch_format(::Format fmt) {
    return fmt == ::Format::COEFFICIENT ? Format::Coefficient : Format::Evaluation;
}

// Deserialize <program_dir>/serialized_probes/<name>.ct; nullptr on error
// (cereal throws on a corrupt .ct, and callers sit in the noexcept flush path).
lbcrypto::Ciphertext<DCRTPoly> load_serialized_probe(const std::string &name) noexcept {
    try {
        auto dir = niobium::compiler().get_program_directory();
        auto ct_path = dir / "serialized_probes" / (name + ".ct");
        if (!std::filesystem::exists(ct_path)) {
            haze::log_error("fhetch::result", "'" + name + "' not found at " + ct_path.string());
            return nullptr;
        }
        lbcrypto::Ciphertext<DCRTPoly> ct;
        if (!lbcrypto::Serial::DeserializeFromFile(ct_path.string(), ct,
                                                   lbcrypto::SerType::BINARY)) {
            haze::log_error("fhetch::result", "failed to deserialize " + ct_path.string());
            return nullptr;
        }
        return ct;
    } catch (const std::exception &e) {
        haze::log_error("fhetch::result", "'" + name + "' load threw: " + e.what());
        return nullptr;
    } catch (...) {
        haze::log_error("fhetch::result", "'" + name + "' load threw (unknown)");
        return nullptr;
    }
}

// Pull one residue's coefficients out of a NativePoly.
std::vector<uint64_t> native_poly_values(const lbcrypto::NativePoly &np) {
    const auto &vals = np.GetValues();
    const size_t n = vals.GetLength();
    std::vector<uint64_t> out;
    out.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        out.push_back(vals[i].ConvertToInt());
    }
    return out;
}

} // namespace

// Called from the noexcept flush path: any throw must become `false`.

NIOBIUM_FHETCH_RESULT_API
bool result(const std::string &name, Polynomial &p) {
    try {
        auto ct = load_serialized_probe(name);
        if (!ct)
            return false;

        const auto &elements = ct->GetElements();
        if (elements.empty()) {
            haze::log_error("fhetch::result", "'" + name + "' has no DCRTPoly elements");
            return false;
        }
        const auto &towers = elements[0].GetAllElements();
        if (towers.empty()) {
            haze::log_error("fhetch::result", "'" + name + "' has no NativePoly towers");
            return false;
        }
        const auto &np = towers[0];
        auto values = native_poly_values(np);
        p = Polynomial::from_data(values, values.size(), openfhe_to_fhetch_format(np.GetFormat()));
        return true;
    } catch (const std::exception &e) {
        haze::log_error("fhetch::result", "'" + name + "' (Polynomial) threw: " + e.what());
        return false;
    } catch (...) {
        return false;
    }
}

NIOBIUM_FHETCH_RESULT_API
bool result(const std::string &name, MRP &m) {
    try {
        auto ct = load_serialized_probe(name);
        if (!ct)
            return false;

        const auto &elements = ct->GetElements();
        if (elements.empty())
            return false;
        const auto &towers = elements[0].GetAllElements();
        if (towers.empty())
            return false;

        std::vector<std::pair<Polynomial, uint64_t>> pairs;
        pairs.reserve(towers.size());
        for (const auto &np : towers) {
            auto values = native_poly_values(np);
            auto poly = Polynomial::from_data(values, values.size(),
                                              openfhe_to_fhetch_format(np.GetFormat()));
            pairs.emplace_back(std::move(poly), np.GetModulus().ConvertToInt());
        }
        m = MRP::from_pairs(pairs);
        return true;
    } catch (const std::exception &e) {
        haze::log_error("fhetch::result", "'" + name + "' (MRP) threw: " + e.what());
        return false;
    } catch (...) {
        return false;
    }
}

NIOBIUM_FHETCH_RESULT_API
bool result(const std::string &name, MRPArray &arr) {
    try {
        auto ct = load_serialized_probe(name);
        if (!ct)
            return false;

        const auto &elements = ct->GetElements();
        MRPArray out(elements.size());
        for (size_t i = 0; i < elements.size(); ++i) {
            const auto &dcrt = elements[i];
            const auto &towers = dcrt.GetAllElements();
            std::vector<std::pair<Polynomial, uint64_t>> pairs;
            pairs.reserve(towers.size());
            for (const auto &np : towers) {
                auto values = native_poly_values(np);
                auto poly = Polynomial::from_data(values, values.size(),
                                                  openfhe_to_fhetch_format(np.GetFormat()));
                pairs.emplace_back(std::move(poly), np.GetModulus().ConvertToInt());
            }
            out[i] = MRP::from_pairs(pairs);
        }
        arr = std::move(out);
        return true;
    } catch (const std::exception &e) {
        haze::log_error("fhetch::result", "'" + name + "' (MRPArray) threw: " + e.what());
        return false;
    } catch (...) {
        return false;
    }
}

} // namespace niobium::fhetch
