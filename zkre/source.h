// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
// Public deterministic source for simulator diagnostics only.
#pragma once
#include "engine.h"
#include <cstdlib>
#include <string>
namespace zkre {
struct Source {
  uint64_t attempts=0;
  std::string script;
  Source():script(std::getenv("ZKRE_TEST_SCRIPT")?std::getenv("ZKRE_TEST_SCRIPT"):"") {}
  uint64_t read(Engine &engine) {
    char c=attempts<script.size()?script[attempts]:'E';
    unsigned status=c=='W'?1:c=='B'?0:c=='D'?3:2;
    ++attempts;
    uint16_t sample=c=='L'?0xdead:c=='T'?uint16_t(attempts^0xbeef):uint16_t(0x1234+attempts*0x101);
    return engine.delivery(status,sample);
  }
};
}
