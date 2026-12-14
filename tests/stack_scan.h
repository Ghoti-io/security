/**
 * @file
 *
 * A stack a test owns, for reading what one call left on it.
 *
 * The buffer handed to pthread_create holds more than stack. The C library
 * puts the thread's own descriptor and thread-local storage at the top of
 * it, above every frame, and the descriptor holds values that belong to the
 * machine and not to the call: the restartable-sequences area there records
 * the number of the CPU the thread is running on. A scan of the whole buffer
 * matched a noise polynomial that is mostly zeros against that number, so its
 * verdict depended on which CPU ran the test and on the kernel under it.
 *
 * So the scan ends at the frame of the function that makes the call. Every
 * frame of the call and of what it calls is below that; nothing above it can
 * be written by the call as stack.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHOTI_IO_GSEC_TEST_STACK_SCAN_H
#define GHOTI_IO_GSEC_TEST_STACK_SCAN_H

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <pthread.h>
#include <vector>

namespace gsectest {

class ScanStack {
 public:
  explicit ScanStack(size_t n) : mem_(n) {}

  /** Paint the buffer, run fn(arg) alone on a thread that uses it as its
   *  stack, and wait for it. */
  void run(void (*fn)(void *), void * arg) {
    std::fill(mem_.begin(), mem_.end(), kPaint);
    Entry entry{fn, arg, 0, 0};
    pthread_attr_t attr;
    pthread_t thread;
    top_ = 0;
    deepest_ = 0;
    ASSERT_EQ(pthread_attr_init(&attr), 0);
    ASSERT_EQ(pthread_attr_setstack(&attr, mem_.data(), mem_.size()), 0);
    ASSERT_EQ(pthread_create(&thread, &attr, start, &entry), 0);
    ASSERT_EQ(pthread_join(thread, nullptr), 0);
    pthread_attr_destroy(&attr);
    uintptr_t base = reinterpret_cast<uintptr_t>(mem_.data());
    ASSERT_GT(entry.frame, base) << "the thread did not use this stack";
    ASSERT_LT(entry.frame, base + mem_.size());
    top_ = entry.frame - base;
#if defined(__GLIBC__)
    /* The descriptor is in the buffer, and above what is scanned. */
    ASSERT_GE(entry.self, base + top_);
    ASSERT_LT(entry.self, base + mem_.size());
#endif
    while (deepest_ < top_ && mem_[deepest_] == kPaint) {
      deepest_++;
    }
    ASSERT_LT(deepest_, top_) << "the call did not run here";
  }

  /** The offset of the lowest byte the call wrote. */
  size_t deepest() const { return deepest_; }

  /** The offset of the frame that made the call: the end of the stack. */
  size_t top() const { return top_; }

  const unsigned char * data() const { return mem_.data(); }

  /** Whether the call's stack holds these bytes. */
  bool holds(const std::vector<uint8_t> & bytes) const {
    const unsigned char * end = mem_.data() + top_;
    return std::search(mem_.data(), end, bytes.begin(), bytes.end()) != end;
  }

 private:
  static constexpr unsigned char kPaint = 0xa5;

  struct Entry {
    void (*fn)(void *);
    void * arg;
    uintptr_t frame;
    uintptr_t self;
  };

  __attribute__((noinline)) static void * start(void * p) {
    Entry * entry = static_cast<Entry *>(p);
    entry->frame = reinterpret_cast<uintptr_t>(__builtin_frame_address(0));
    entry->self = (uintptr_t)pthread_self();
    entry->fn(entry->arg);
    return nullptr;
  }

  std::vector<unsigned char> mem_;
  size_t top_ = 0;
  size_t deepest_ = 0;
};

/** A call that leaves bytes on its stack: the control a scan is shown before
 *  its verdict is believed. */
__attribute__((noinline)) inline void leave_on_stack(void * arg) {
  const std::vector<uint8_t> * bytes =
      static_cast<const std::vector<uint8_t> *>(arg);
  volatile unsigned char left[64];
  for (size_t i = 0; i < sizeof left; i++) {
    left[i] = i < bytes->size() ? (*bytes)[i] : 0;
  }
}

} /* namespace gsectest */

#endif /* GHOTI_IO_GSEC_TEST_STACK_SCAN_H */
