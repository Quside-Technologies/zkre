// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
// Experimental seed-binding contract, laboratory revisions 1 and 2. Not a standard wire format.
#pragma once
#include <algorithm>
#include <array>
#include <cstdint>
#include <sodium.h>

namespace zkre {
using digest = std::array<unsigned char, 32>;
inline void be64(unsigned char *p, uint64_t v) {
  for (int i=7; i>=0; --i) { p[i]=v&255; v>>=8; }
}
inline uint64_t word(const unsigned char *p) {
  uint64_t v=0; for (int i=0;i<8;++i) v=(v<<8)|p[i]; return v;
}
enum { IDLE, ACTIVE, FROZEN, PREPARING };
enum { BEGIN, CAPTURE, RELEASE, ABORT, BEGIN_CONTEXT, ABSORB_CONTEXT, SEAL_CONTEXT };
enum { OK, BAD_STATE, BAD_ARGUMENT, EXHAUSTED };
// One protected collector per hart (M in Spike, delegated HS in Salus). Fixed lab boot/source identifiers are NOT
// persistent epochs. No attestation/anti-replay claim is made by this engine.
struct Engine {
  uint64_t hart=0, state=IDLE, serial=0, total=0, count=0, alarms=0;
  uint64_t source_alarms=0;
  bool dead=false;
  uint64_t revision=1, expected=0, absorbed=0;
  std::array<unsigned char,256> context_bytes{};
  digest binding{};
  std::array<uint64_t,16> frozen{};
  uint64_t control(uint64_t op, uint64_t context) {
    if (op!=BEGIN && op!=BEGIN_CONTEXT && op!=ABSORB_CONTEXT && context) return BAD_ARGUMENT;
    if (op==BEGIN_CONTEXT) {
      if (state!=IDLE) return BAD_STATE;
      if (!context || context>context_bytes.size()) return BAD_ARGUMENT;
      if (serial==UINT64_MAX) return EXHAUSTED;
      ++serial; revision=2; expected=context; absorbed=0;
      count=alarms=0; context_bytes.fill(0); binding.fill(0);
      state=PREPARING; return OK;
    }
    if (op==ABSORB_CONTEXT) {
      if (state!=PREPARING || absorbed>=expected) return BAD_STATE;
      unsigned char bytes[8]; be64(bytes,context);
      auto n=std::min<uint64_t>(8,expected-absorbed);
      for(uint64_t i=n;i<8;++i) if(bytes[i]) return BAD_ARGUMENT;
      std::copy(bytes,bytes+n,context_bytes.begin()+absorbed);
      absorbed+=n; return OK;
    }
    if (op==SEAL_CONTEXT) {
      if (state!=PREPARING || absorbed!=expected) return BAD_STATE;
      constexpr char tag[]="ZKRE-CONTEXT-INIT-v2";
      std::array<unsigned char,sizeof(tag)+40+256> input{};
      std::copy(tag,tag+sizeof(tag),input.begin());
      uint64_t fields[]={1,hart,1,serial,expected};
      for(int i=0;i<5;++i) be64(input.data()+sizeof(tag)+8*i,fields[i]);
      std::copy(context_bytes.begin(),context_bytes.begin()+expected,input.begin()+sizeof(tag)+40);
      crypto_hash_sha256(binding.data(),input.data(),sizeof(tag)+40+expected);
      context_bytes.fill(0); state=ACTIVE; return OK;
    }
    if (op==BEGIN) {
      if (state!=IDLE) return BAD_STATE;
      if (serial==UINT64_MAX) return EXHAUSTED;
      ++serial; revision=1; count=alarms=0;
      // tag including NUL || lab boot || hart || source || txn || context64
      constexpr char tag[]="ZKRE-SEED-INIT-v1";
      std::array<unsigned char,sizeof(tag)+40> input{};
      std::copy(tag,tag+sizeof(tag),input.begin());
      uint64_t fields[]={1,hart,1,serial,context};
      for(int i=0;i<5;++i) be64(input.data()+sizeof(tag)+8*i,fields[i]);
      crypto_hash_sha256(binding.data(),input.data(),input.size());
      state=ACTIVE; return OK;
    }
    if (op==CAPTURE) {
      if (state!=ACTIVE || !count) return BAD_STATE;
      frozen={0x5a4b524500000000ULL|revision,16,1,hart,1,serial,count,total,
              alarms,source_alarms,0,0,0,0,0,0};
      for(int i=0;i<4;++i) frozen[10+i]=word(binding.data()+8*i);
      // Word 14 is a validity flag; history cannot be erased by recovery.
      frozen[14]=alarms==0; state=FROZEN; return OK;
    }
    if (op==RELEASE) {
      if(state!=FROZEN) return BAD_STATE;
    } else if(op==ABORT) {
      if(state!=ACTIVE && state!=PREPARING) return BAD_STATE;
    } else return BAD_ARGUMENT;
    binding.fill(0); frozen.fill(0); context_bytes.fill(0);
    count=alarms=expected=absorbed=0; state=IDLE; return OK;
  }
  // Called by source monitoring even when no software reads seed.
  void observe(unsigned status) {
    if(status==3) dead=true;
    uint64_t alarm=status==0 ? 1 : status==3 ? 2 : 0;
    source_alarms|=alarm;
    if(state==ACTIVE || state==PREPARING) alarms|=alarm;
  }
  bool exhausted() const { return total==UINT64_MAX || (state==ACTIVE && count==UINT64_MAX); }
  uint64_t delivery(unsigned status, uint16_t sample) {
    if(dead) status=3; // DEAD is terminal until source reset, not transient WAIT.
    observe(status);
    if(status!=2) return uint64_t(status)<<30;
    // The instruction layer checks exhaustion BEFORE accessing the source.
    ++total;
    if(state==ACTIVE) {
      ++count;
      constexpr char tag[]="ZKRE-SEED-SAMPLE-v1";
      std::array<unsigned char,sizeof(tag)+32+8+2> input{};
      std::copy(tag,tag+sizeof(tag),input.begin());
      std::copy(binding.begin(),binding.end(),input.begin()+sizeof(tag));
      be64(input.data()+sizeof(tag)+32,count);
      input[input.size()-2]=sample>>8; input.back()=sample&255;
      crypto_hash_sha256(binding.data(),input.data(),input.size());
    }
    return (uint64_t(2)<<30)|sample;
  }
};
}
