#ifndef GHOSTLOCK_UMH_FORWARD_FRONTEND_HPP
#define GHOSTLOCK_UMH_FORWARD_FRONTEND_HPP

#include "route/component_catalog.hpp"
#include "route/frontend_contract.hpp"
#include "session/stage_types.hpp"

namespace ghostlock::session {
    struct ExploitSession;
}

namespace ghostlock::session::frontend {
    /* UMH-forward frontend procedure: terminal handoff without KernelSU
     * binding (see route/frontend_contract.hpp). */
    StageResult run_umh_forward_handoff(ExploitSession &session, const VictimChain &chain);

    /* Availability is owned by component_catalog::frontend_available(); the
     * execution policy carries only the id and the terminal step. */
    struct UmhForwardPolicy final {
        static constexpr runtime::FrontendKind kind = runtime::FrontendKind::UmhForward;

        /* Frontend step: settle, release child state and finish without KernelSU. */
        [[nodiscard]] static StageResult run(ExploitSession &session, const VictimChain &chain);
    };

    static_assert(UmhForwardPolicy::kind == runtime::frontend::UmhForwardFrontend::kind);
    static_assert(runtime::FrontendIdentity<UmhForwardPolicy>);
    static_assert(runtime::FrontendExecution<UmhForwardPolicy>);
} // namespace ghostlock::session::frontend

#endif
