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
 * The function that makes the call is not the thread's start routine. After
 * the start routine returns, the thread's exit path runs in the stack just
 * below its frame and overwrites whatever a call left there, which on arm64
 * reached about 2 KiB down. A secret in a shallow frame would be gone before
 * it was looked for. So the start routine keeps a large unused frame between
 * itself and the call: the exit path runs in that, above the end of the scan.
 * test_stack_scan.cpp holds the scan to seeing bytes left at every depth.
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
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

namespace gsectest {

/** What a scan looks for: a name and the bytes. */
using Needles = std::vector<std::pair<std::string, std::vector<uint8_t>>>;

/* One limb. A part of a signing nonce's inverse this long, over a few
 * signatures, is enough to solve for the private key. */
constexpr size_t kFragment = 8;

/** Every run of eight bytes of a value, at every offset, but for those with so
 *  few different bytes that any frame may hold them. */
inline void add_fragments(Needles & out, const std::string & what,
    const std::vector<uint8_t> & bytes) {
  for (size_t at = 0; at + kFragment <= bytes.size(); at++) {
    std::vector<uint8_t> piece(bytes.begin() + at,
        bytes.begin() + at + kFragment);
    std::vector<uint8_t> sorted = piece;
    std::sort(sorted.begin(), sorted.end());
    if (std::unique(sorted.begin(), sorted.end()) - sorted.begin() >= 5) {
      out.emplace_back(what + "@" + std::to_string(at), std::move(piece));
    }
  }
}

/** A number as the library holds it in bytes and in limbs: its fragments, in
 *  the order given and reversed. */
inline void add_number(Needles & out, const std::string & what,
    const void * data, size_t n) {
  const unsigned char * p = static_cast<const unsigned char *>(data);
  const std::vector<uint8_t> forward(p, p + n);
  const std::vector<uint8_t> backward(forward.rbegin(), forward.rend());
  add_fragments(out, what, forward);
  add_fragments(out, what + " reversed", backward);
}

class ScanStack {
 public:
  explicit ScanStack(size_t n) : mem_(n) {}

  /** Paint the buffer, run fn(arg) alone on a thread that uses it as its
   *  stack, and wait for it. */
  void run(void (*fn)(void *), void * arg) {
    std::fill(mem_.begin(), mem_.end(), kPaint);
    fragments_.clear();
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
    ASSERT_LE(top_, mem_.size() - kExitRoom)
        << "the compiler dropped the room for the thread's exit path";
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
    if (bytes.size() == kFragment) {
      /* There are thousands of these to a call: index the stack once. */
      if (fragments_.empty()) {
        for (size_t at = 0; at + kFragment <= top_; at++) {
          fragments_.insert(word(mem_.data() + at));
        }
      }
      return fragments_.count(word(bytes.data())) != 0;
    }
    const unsigned char * end = mem_.data() + top_;
    return std::search(mem_.data(), end, bytes.begin(), bytes.end()) != end;
  }

 private:
  static constexpr unsigned char kPaint = 0xa5;
  /* Room for the thread's exit path, above everything that is scanned. Far
   * more than it has been seen to use. */
  static constexpr size_t kExitRoom = 32 * 1024;

  struct Entry {
    void (*fn)(void *);
    void * arg;
    uintptr_t frame;
    uintptr_t self;
  };

  __attribute__((noinline)) static void call(Entry * entry) {
    entry->frame = reinterpret_cast<uintptr_t>(__builtin_frame_address(0));
    entry->fn(entry->arg);
    /* Not a tail call: fn's frames must be below the recorded one. */
    __asm__ __volatile__("" ::: "memory");
  }

  __attribute__((noinline)) static void * start(void * p) {
    Entry * entry = static_cast<Entry *>(p);
    volatile unsigned char exit_room[kExitRoom];
    exit_room[0] = 0;
    /* The array's address escapes, so all of it is in the frame. Clang on
     * arm64 otherwise kept only the byte that is used. */
    __asm__ __volatile__("" : : "r"(exit_room) : "memory");
    entry->self = (uintptr_t)pthread_self();
    call(entry);
    /* Read after the call, so the room is still there while it runs. */
    (void)exit_room[0];
    return nullptr;
  }

  static uint64_t word(const unsigned char * p) {
    uint64_t w;
    std::memcpy(&w, p, sizeof w);
    return w;
  }

  std::vector<unsigned char> mem_;
  mutable std::unordered_set<uint64_t> fragments_;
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

/** The same, from a frame `depth` bytes further down. */
struct LeaveAt {
  size_t depth;
  const std::vector<uint8_t> * bytes;
};

__attribute__((noinline)) inline void leave_on_stack_at(void * arg) {
  const LeaveAt * at = static_cast<const LeaveAt *>(arg);
  volatile unsigned char * gap =
      static_cast<volatile unsigned char *>(__builtin_alloca(at->depth + 1));
  gap[0] = 0;
  leave_on_stack(const_cast<std::vector<uint8_t> *>(at->bytes));
  (void)gap[0];
}

} /* namespace gsectest */

#endif /* GHOTI_IO_GSEC_TEST_STACK_SCAN_H */
