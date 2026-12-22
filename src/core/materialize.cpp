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
#include "common/errors.hpp"
#include "common/handle.hpp"
#include "core/allocator.hpp"
#include "core/backend.hpp"
#include "core/epoch.hpp"
#include "core/polynomial_io.hpp"
#include "core/upload_files.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <haze/replay_bridge.h>
#include <ios>
#include <niobium/fhetch_api.h>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace haze {

namespace fhetch = niobium::fhetch;

std::expected<void, HazeInternalError> EpochState::materialize_epoch(bool run_replay,
                                                                     const HandedLabels &handed) {
    // Never clears epoch state on any return path — finalize_locked is the sole
    // clearer, once, after this returns.
    // Step 0: the upload files an earlier recording of this program left name other values, so
    // they go before anything of this one is written, whatever this finalize then does. A
    // failure here is returned only once the recorder is stopped (below): the caller clears the
    // epoch either way, and an open recorder would take the next epoch's nodes into this trace.
    const auto stem = CompilerBackend::program_stem();
    const std::expected<void, HazeInternalError> removed =
        stem ? remove_upload_files(*stem) : std::expected<void, HazeInternalError>{};
    // Step 1: write the trace; the replay-bridge post-recording hook runs
    // inside the vendor stop(), so drain its failure flag right after.
    if (!CompilerBackend::stop_recording()) {
        record_internal_error(HazeInternalError::BackendReplayFailed,
                              "materialize_epoch (stop_recording)");
        return std::unexpected(HazeInternalError::BackendReplayFailed);
    }
    if (hazeReplayBridgeTakeHookHadError() != 0) {
        record_internal_error(
            HazeInternalError::BridgeHookFailed,
            "post_recording_hook reported per-input/output failures (see prior log entries)");
        return std::unexpected(HazeInternalError::BridgeHookFailed);
    }
    if (!stem)
        return std::unexpected(HazeInternalError::BackendReplayFailed);
    if (!removed)
        return removed;
    // haze checks the labels before handing them over, so the recorder refuses only what haze
    // cannot see (it warns why); the program is written, but without what the labels promised.
    if (!handed.labels.empty() &&
        !CompilerBackend::wrote_binding_files(*stem, !handed.metadata.empty())) {
        record_internal_error(HazeInternalError::InvalidArgument,
                              "materialize_epoch: the recorder wrote no binding record for the "
                              "labels (see its warning); the program takes no uploads");
        return std::unexpected(HazeInternalError::InvalidArgument);
    }
    if (auto written = write_upload_files(*stem, handed.uploads); !written)
        return written;

    // hazeWriteProgram() stops here: the program dir is complete and there
    // is no in-process result to read back.
    if (!run_replay) {
        return {};
    }

    // Step 2: dispatch replay per the configured target.
    if (!CompilerBackend::replay()) {
        record_internal_error(HazeInternalError::BackendReplayFailed, "materialize_epoch (replay)");
        return std::unexpected(HazeInternalError::BackendReplayFailed);
    }

    // Step 3: per-output shadow population; any failure aborts so a stale
    // shadow can't surface as a silent wrong-value D2H.
    //
    // A grouped residue is populated from its group's MRP probe - the only
    // entry it has - and everything else from its own SRP probe. The split
    // mirrors tag_pending_outputs_locked exactly; read it alongside this.
    for (const auto &name : mrp_.pending_names()) {
        const auto *g = mrp_.find(name);
        if (g == nullptr) {
            // pending is a subset of known; a miss is a registry bug.
            record_internal_error(
                HazeInternalError::BackendOutputMissing,
                ("materialize_epoch: pending MRP group '" + name + "' missing from the registry")
                    .c_str());
            return std::unexpected(HazeInternalError::BackendOutputMissing);
        }
        fhetch::MRP result_mrp;
        if (!fhetch::result(name, result_mrp)) {
            record_internal_error(HazeInternalError::BackendOutputMissing,
                                  ("result('" + name + "') unavailable for the MRP group").c_str());
            return std::unexpected(HazeInternalError::BackendOutputMissing);
        }
        for (std::size_t i = 0; i < g->addrs.size(); ++i) {
            std::vector<uint64_t> values;
            if (!decode_result_values(result_mrp[g->moduli[i]], values)) {
                std::ostringstream body;
                body << "failed to extract values for MRP output '" << name << "' residue "
                     << g->moduli[i] << " at addr 0x" << std::hex << to_uintptr(g->addrs[i])
                     << std::dec;
                record_internal_error(HazeInternalError::BackendOutputDecodeFailed,
                                      body.str().c_str());
                return std::unexpected(HazeInternalError::BackendOutputDecodeFailed);
            }
            if (auto r = allocator().update_shadow(g->addrs[i], std::move(values)); !r) {
                return std::unexpected(r.error());
            }
            note_result_format_locked(g->addrs[i]);
        }
    }

    for (const auto &[addr, name] : pending_outputs_) {
        if (mrp_.pending_group_for(addr) != nullptr)
            continue;
        fhetch::Polynomial result_poly;
        if (!fhetch::result(name, result_poly)) {
            std::ostringstream body;
            body << "result('" << name << "') unavailable for addr 0x" << std::hex
                 << to_uintptr(addr) << std::dec;
            record_internal_error(HazeInternalError::BackendOutputMissing, body.str().c_str());
            return std::unexpected(HazeInternalError::BackendOutputMissing);
        }
        std::vector<uint64_t> values;
        if (!decode_result_values(result_poly, values)) {
            std::ostringstream body;
            body << "failed to extract values for output '" << name << "' at addr 0x" << std::hex
                 << to_uintptr(addr) << std::dec;
            record_internal_error(HazeInternalError::BackendOutputDecodeFailed, body.str().c_str());
            return std::unexpected(HazeInternalError::BackendOutputDecodeFailed);
        }
        if (auto r = allocator().update_shadow(addr, std::move(values)); !r) {
            return std::unexpected(r.error());
        }
        note_result_format_locked(addr);
    }

    return {};
}

} // namespace haze
