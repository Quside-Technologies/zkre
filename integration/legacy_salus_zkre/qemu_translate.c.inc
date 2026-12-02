// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
/* Private custom-0 laboratory extension, available only in RV64 system builds. */
static bool gen_zkae(DisasContext *ctx, arg_r *a, unsigned op)
{
    if (get_xl(ctx) != MXL_RV64) { return false; }
    TCGv result = dest_gpr(ctx, a->rd);
    gen_helper_zkae(result, tcg_env, get_gpr(ctx, a->rs1, EXT_NONE),
                    get_gpr(ctx, a->rs2, EXT_NONE), tcg_constant_i32(op));
    gen_set_gpr(ctx, a->rd, result);
    return true;
}
static bool trans_zkae_rnd(DisasContext *ctx, arg_r *a) { return gen_zkae(ctx, a, 0); }
static bool trans_zkae_est(DisasContext *ctx, arg_r *a) { return a->rs2 == 0 && gen_zkae(ctx, a, 1); }
static bool trans_zkae_info(DisasContext *ctx, arg_r *a) { return a->rs2 == 0 && gen_zkae(ctx, a, 2); }
static bool trans_zkae_ctrl(DisasContext *ctx, arg_r *a) { return gen_zkae(ctx, a, 3); }
