// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
// Shared functional engine with Spike. Equality checks validate adapter wiring;
// Python independently checks the context encoding, count and SHA-256 binding.
#include "zkre_engine.h"
#include "zkre_source.h"
struct Model { zkre::Engine engine; zkre::Source source; };
static Model &get(void **state, uint64_t hart) {
    if (!*state) { auto *m=new Model; m->engine.hart=hart; *state=m; }
    return *static_cast<Model *>(*state);
}
extern "C" uint64_t zkre_model_exec(void **state,uint64_t hart,unsigned op,uint64_t a,uint64_t b) {
    auto &m=get(state,hart);
    if(op==1) return m.engine.state==zkre::FROZEN && a<16 ? m.engine.frozen[a] : 0;
    if(op==2) return a==0?2:a==1?16:a==2?256:0;
    if(op==3) return m.engine.control(a,b);
    std::abort();
}
extern "C" bool zkre_model_can_read(void **state,uint64_t hart) {
    auto &e=get(state,hart).engine;
    return !e.exhausted() && e.state!=zkre::PREPARING;
}
extern "C" uint64_t zkre_model_seed(void **state,uint64_t hart) {
    auto &m=get(state,hart); return m.source.read(m.engine);
}
extern "C" void zkre_model_reset(void **state) {
    delete static_cast<Model *>(*state); *state=nullptr;
}
