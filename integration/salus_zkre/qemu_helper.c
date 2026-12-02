// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
#include "qemu/osdep.h"
#include "cpu.h"
#include "internals.h"
#include "exec/exec-all.h"
#include "exec/helper-proto.h"
extern uint64_t zkre_model_exec(void **state,uint64_t hart,unsigned op,uint64_t a,uint64_t b);

target_ulong HELPER(zkre)(CPURISCVState *env,target_ulong a,target_ulong b,uint32_t op)
{
    if (env->zkre_disabled || !riscv_cpu_cfg(env)->ext_zkr || env->priv < PRV_S ||
        env->virt_enabled || env->misa_mxl != MXL_RV64 ||
        (env->priv == PRV_S && !(env->mseccfg & MSECCFG_SSEED))) {
        riscv_raise_exception(env, RISCV_EXCP_ILLEGAL_INST, GETPC());
    }
    return zkre_model_exec(&env->zkre_state, env->mhartid, op, a, b);
}
