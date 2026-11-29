#include "engine.h"
#include <cassert>
int main() {
  zkre::Engine staged;
  assert(staged.control(zkre::BEGIN_CONTEXT,257)==zkre::BAD_ARGUMENT);
  assert(staged.control(zkre::BEGIN_CONTEXT,9)==zkre::OK);
  assert(staged.control(zkre::SEAL_CONTEXT,0)==zkre::BAD_STATE);
  assert(staged.control(zkre::ABSORB_CONTEXT,0x0102030405060708)==zkre::OK);
  assert(staged.control(zkre::ABSORB_CONTEXT,0x0900000000000001)==zkre::BAD_ARGUMENT);
  assert(staged.absorbed==8);
  assert(staged.control(zkre::ABSORB_CONTEXT,0x0900000000000000)==zkre::OK);
  assert(staged.control(zkre::ABSORB_CONTEXT,0)==zkre::BAD_STATE);
  assert(staged.control(zkre::SEAL_CONTEXT,0)==zkre::OK);
  auto v2=staged.binding;
  staged.delivery(2,42);
  assert(staged.control(zkre::CAPTURE,0)==zkre::OK);
  assert(staged.frozen[0]==0x5a4b524500000002ULL);
  assert(staged.control(zkre::RELEASE,0)==zkre::OK);
  assert(staged.control(zkre::BEGIN_CONTEXT,9)==zkre::OK);
  assert(staged.control(zkre::ABORT,0)==zkre::OK);
  assert(staged.binding!=v2 && staged.absorbed==0);
  zkre::Engine e;
  assert(e.control(zkre::CAPTURE,0)==zkre::BAD_STATE);
  assert(e.control(zkre::BEGIN,7)==zkre::OK);
  auto initial=e.binding;
  assert(e.delivery(1,123)==(1ULL<<30)); // WAIT carries no sample
  assert(e.binding==initial && e.count==0 && e.alarms==0);
  assert(e.control(zkre::CAPTURE,0)==zkre::BAD_STATE);
  e.delivery(2,42);
  e.observe(0); // asynchronous BIST, with no seed access
  e.observe(2); // recovery does not erase the interval failure
  assert(e.control(zkre::CAPTURE,0)==zkre::OK);
  auto capture=e.frozen;
  assert(capture[8]==1 && capture[14]==0);
  assert(e.control(zkre::ABORT,0)==zkre::BAD_STATE);
  e.observe(3);
  assert(e.frozen==capture); // later events cannot rewrite the frozen interval
  assert(e.control(zkre::RELEASE,1)==zkre::BAD_ARGUMENT);
  assert(e.frozen==capture);
  assert(e.control(zkre::RELEASE,0)==zkre::OK);
  assert(e.source_alarms==3);
  assert(e.delivery(2,123)==(3ULL<<30)); // recovery cannot clear DEAD
  assert(e.control(zkre::BEGIN,7)==zkre::OK);
  assert(e.binding!=initial); // serial distinguishes otherwise identical context
  assert(e.control(zkre::ABORT,0)==zkre::OK);
  assert(e.binding==zkre::digest{});
  e.serial=UINT64_MAX;
  assert(e.control(zkre::BEGIN,7)==zkre::EXHAUSTED);
  e.total=UINT64_MAX;
  assert(e.exhausted());
}
