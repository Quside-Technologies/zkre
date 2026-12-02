// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
static bool gen_zkre(DisasContext *ctx,arg_r *a,unsigned op)
{
    if (get_xl(ctx) != MXL_RV64) { return false; }
    TCGv result=dest_gpr(ctx,a->rd);
    gen_helper_zkre(result,tcg_env,get_gpr(ctx,a->rs1,EXT_NONE),
                    get_gpr(ctx,a->rs2,EXT_NONE),tcg_constant_i32(op));
    gen_set_gpr(ctx,a->rd,result);
    return true;
}
static bool trans_zkre_est(DisasContext *ctx,arg_r *a) { return a->rs2==0 && gen_zkre(ctx,a,1); }
static bool trans_zkre_info(DisasContext *ctx,arg_r *a) { return a->rs2==0 && gen_zkre(ctx,a,2); }
static bool trans_zkre_ctrl(DisasContext *ctx,arg_r *a) { return gen_zkre(ctx,a,3); }
