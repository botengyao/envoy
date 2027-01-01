#pragma once

#include "absl/base/attributes.h"

namespace Envoy {

/**
 * ConstSingleton allows easy global cross-thread access to a const object.
 *
 * This singleton should be used for data which is initialized once at
 * start-up and then be treated as immutable const data thereafter.
 */
template <class T> class ConstSingleton {
public:
  /**
   * Obtain an instance of the singleton for class T.
   * @return const T& a reference to the singleton for class T.
   */
  static const T& get() {
    static const T& instance = create();
    return instance;
  }

private:
  // Not inlined, because get() is called on hot paths and would become too large to be inlined.
  ABSL_ATTRIBUTE_NOINLINE static const T& create() { return *new T(); }
};

} // namespace Envoy
