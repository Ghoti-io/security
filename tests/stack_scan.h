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
 * SPARC holds a function's registers in a window, and the window of one that
 * has returned keeps its values until another function takes it and, needing
 * the room, has them written into its own frame, which may be a shallow one
 * that no clear reaches. So there the call starts with the windows zeroed, as
 * it starts with the stack painted, and what the windows hold when it returns
 * is copied to the bottom of the buffer and scanned with the stack. Reading
 * that many windows comes round to those of the live frames under the call,
 * so the windows are read before the call too, and a word it did not change
 * is not its leftover.
 *
 * Windows has no way to hand a thread its stack. There the thread paints the
 * stack below the frame that makes the call, makes the call, and copies what
 * is below that frame into the buffer before anything else runs there. One
 * thread makes every call of a ScanStack, so that each finds its stack at the
 * same addresses: with a thread for each, the addresses alternated, and a byte
 * of a pointer into the stack read as a byte that depends on a secret.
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
#if defined(_WIN32)
#include <windows.h>
/* A macro for "struct", and a name the tests use. */
#undef interface
#else
#include <pthread.h>
#endif
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

namespace gsectest {

#if defined(__sparc__) && defined(__arch64__)
/* One window more than the most that SPARC V9 has beyond the one in use. */
constexpr size_t kWindows = 31;
/* %l0-%l7, %o0-%o5 and %o7. */
constexpr size_t kWindowWords = 15;

#define GSEC_WINDOW_EACH(text) ".rept 31\n\t" text ".endr\n\t"

/* The windows are written to the stack as more are taken than the processor
 * has, each at its own frame. The passes below take theirs from a buffer of
 * their own, so that nothing is written on the stack under test but the
 * registers of the frames that are already live. %sp is biased by 2047 and the
 * address it stands for is a multiple of 16. Both passes are part of the
 * function that makes the call: a function of their own would have its window
 * written where the call's frames were. */
constexpr size_t kSideStack = 32 * 1024;

__attribute__((always_inline)) inline uintptr_t windows_side_sp() {
  static __thread unsigned char side[kSideStack] __attribute__((aligned(16)));
  return reinterpret_cast<uintptr_t>(side + kSideStack - 512) - 2047;
}

#define GSEC_WINDOW_DOWN                                                       \
  "sub %[sp], %%sp, %%g2\n\tsave %%sp, %%g2, %%sp\n\t"

/* Zero every window but those of the live frames. */
__attribute__((always_inline)) inline void windows_zero() {
  __asm__ __volatile__(GSEC_WINDOW_DOWN
      /* This one too, or the restores below would bring it back as it was. */
      "clr %%l0\n\tclr %%l1\n\tclr %%l2\n\tclr %%l3\n\t"
      "clr %%l4\n\tclr %%l5\n\tclr %%l6\n\tclr %%l7\n\t"
      "clr %%o0\n\tclr %%o1\n\tclr %%o2\n\tclr %%o3\n\t"
      "clr %%o4\n\tclr %%o5\n\tclr %%o7\n\t"
      GSEC_WINDOW_EACH("save %%sp, -176, %%sp\n\t"
          "clr %%l0\n\tclr %%l1\n\tclr %%l2\n\tclr %%l3\n\t"
          "clr %%l4\n\tclr %%l5\n\tclr %%l6\n\tclr %%l7\n\t"
          "clr %%o0\n\tclr %%o1\n\tclr %%o2\n\tclr %%o3\n\t"
          "clr %%o4\n\tclr %%o5\n\tclr %%o7\n\t")
      GSEC_WINDOW_EACH("restore\n\t") "restore\n\t"
      :: [sp] "r"(windows_side_sp()) : "g2", "memory");
}

/* Copy what those windows hold to out, without writing them first. */
__attribute__((always_inline)) inline void windows_read(uint64_t * out) {
  register uint64_t * at __asm__("g1") = out;
  __asm__ __volatile__(GSEC_WINDOW_DOWN
      GSEC_WINDOW_EACH("save %%sp, -176, %%sp\n\t"
          "stx %%l0, [%%g1 + 0]\n\tstx %%l1, [%%g1 + 8]\n\t"
          "stx %%l2, [%%g1 + 16]\n\tstx %%l3, [%%g1 + 24]\n\t"
          "stx %%l4, [%%g1 + 32]\n\tstx %%l5, [%%g1 + 40]\n\t"
          "stx %%l6, [%%g1 + 48]\n\tstx %%l7, [%%g1 + 56]\n\t"
          "stx %%o0, [%%g1 + 64]\n\tstx %%o1, [%%g1 + 72]\n\t"
          "stx %%o2, [%%g1 + 80]\n\tstx %%o3, [%%g1 + 88]\n\t"
          "stx %%o4, [%%g1 + 96]\n\tstx %%o5, [%%g1 + 104]\n\t"
          "stx %%o7, [%%g1 + 112]\n\t"
          "add %%g1, 120, %%g1\n\t")
      GSEC_WINDOW_EACH("restore\n\t") "restore\n\t"
      : "+r"(at) : [sp] "r"(windows_side_sp()) : "g2", "memory");
}

#undef GSEC_WINDOW_DOWN
#undef GSEC_WINDOW_EACH
#endif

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
#if defined(_WIN32)
  /* The copy is a little longer than what was painted: the painter's own
   * frame is between that and the frame that makes the call. */
  explicit ScanStack(size_t n) : mem_(n + kSlack), painted_(n) {}

  ~ScanStack() {
    if (thread_ != nullptr) {
      entry_.fn = nullptr;
      SetEvent(go_);
      WaitForSingleObject(thread_, INFINITE);
      CloseHandle(thread_);
      CloseHandle(go_);
      CloseHandle(done_);
    }
  }

  ScanStack(const ScanStack &) = delete;
  ScanStack & operator=(const ScanStack &) = delete;
#else
  explicit ScanStack(size_t n) : mem_(n) {}
#endif

  /** Paint the buffer, run fn(arg) alone on a thread that uses it as its
   *  stack, and wait for it. */
  void run(void (*fn)(void *), void * arg) {
    std::fill(mem_.begin(), mem_.end(), kPaint);
    fragments_.clear();
    top_ = 0;
    deepest_ = 0;
#if defined(_WIN32)
    if (thread_ == nullptr) {
      go_ = CreateEventA(nullptr, FALSE, FALSE, nullptr);
      done_ = CreateEventA(nullptr, FALSE, FALSE, nullptr);
      ASSERT_NE(go_, nullptr);
      ASSERT_NE(done_, nullptr);
      thread_ = CreateThread(nullptr, painted_ + kExitRoom, start, this,
          STACK_SIZE_PARAM_IS_A_RESERVATION, nullptr);
      ASSERT_NE(thread_, nullptr);
    }
    entry_ = Entry{fn, arg, painted_, mem_.data(), mem_.size(), 0, 0};
    ASSERT_TRUE(SetEvent(go_));
    ASSERT_EQ(WaitForSingleObject(done_, INFINITE), WAIT_OBJECT_0);
    const Entry entry = entry_;
    ASSERT_GT(entry.frame, entry.low) << "the thread did not paint";
    ASSERT_LE(entry.frame - entry.low, mem_.size())
        << "the painter's frame is larger than the room kept for it";
    base_ = entry.low;
    top_ = entry.frame - entry.low;
#else
    Entry entry{};
    entry.fn = fn;
    entry.arg = arg;
    pthread_attr_t attr;
    pthread_t thread;
    ASSERT_EQ(pthread_attr_init(&attr), 0);
    ASSERT_EQ(pthread_attr_setstack(&attr, mem_.data(), mem_.size()), 0);
    ASSERT_EQ(pthread_create(&thread, &attr, start, &entry), 0);
    ASSERT_EQ(pthread_join(thread, nullptr), 0);
    pthread_attr_destroy(&attr);
    uintptr_t base = reinterpret_cast<uintptr_t>(mem_.data());
    ASSERT_GT(entry.frame, base) << "the thread did not use this stack";
    ASSERT_LT(entry.frame, base + mem_.size());
    base_ = base;
    top_ = entry.frame - base;
    ASSERT_LE(top_, mem_.size() - kExitRoom)
        << "the compiler dropped the room for the thread's exit path";
#if defined(__GLIBC__)
    /* The descriptor is in the buffer, and above what is scanned. */
    ASSERT_GE(entry.self, base + top_);
    ASSERT_LT(entry.self, base + mem_.size());
#endif
#endif
    while (deepest_ < top_ && mem_[deepest_] == kPaint) {
      deepest_++;
    }
    ASSERT_LT(deepest_, top_) << "the call did not run here";
#if defined(__sparc__) && defined(__arch64__)
    ASSERT_LE(sizeof entry.windows, deepest_)
        << "no room below the call for its register windows";
    for (size_t i = 0; i < kWindows * kWindowWords; i++) {
      if (entry.windows[i] == entry.before[i]) {
        entry.windows[i] = 0;
      }
    }
    std::memcpy(mem_.data(), entry.windows, sizeof entry.windows);
#endif
  }

  /** The address the call's stack had at offset zero: data() itself, or on
   *  Windows where the copy came from. */
  uintptr_t base() const { return base_; }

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

#if defined(_WIN32)
  static constexpr size_t kSlack = 4096;

  struct Entry {
    void (*fn)(void *);
    void * arg;
    size_t painted;
    unsigned char * copy;
    size_t room;
    uintptr_t frame;
    uintptr_t low;
  };

  /* Its own frame, so it is gone, and the call's starts where it did, when
   * the call is made. alloca touches each page on the way down. */
  __attribute__((noinline)) static uintptr_t paint(size_t n) {
    volatile unsigned char * p =
        static_cast<volatile unsigned char *>(__builtin_alloca(n));
    for (size_t i = 0; i < n; i++) {
      p[i] = kPaint;
    }
    return reinterpret_cast<uintptr_t>(p);
  }

  __attribute__((noinline)) static void call(Entry * entry) {
    entry->frame = reinterpret_cast<uintptr_t>(__builtin_frame_address(0));
    entry->low = paint(entry->painted);
    entry->fn(entry->arg);
    /* Byte by byte and here: a call to copy it would write on it. */
    const volatile unsigned char * from =
        reinterpret_cast<const volatile unsigned char *>(entry->low);
    size_t n = entry->frame - entry->low;
    if (n > entry->room) {
      return;
    }
    for (size_t i = 0; i < n; i++) {
      entry->copy[i] = from[i];
    }
  }

  static DWORD WINAPI start(void * p) {
    ScanStack * stack = static_cast<ScanStack *>(p);
    for (;;) {
      if (WaitForSingleObject(stack->go_, INFINITE) != WAIT_OBJECT_0 ||
          stack->entry_.fn == nullptr) {
        return 0;
      }
      call(&stack->entry_);
      SetEvent(stack->done_);
    }
  }
#else
  struct Entry {
    void (*fn)(void *);
    void * arg;
    uintptr_t frame;
    uintptr_t self;
#if defined(__sparc__) && defined(__arch64__)
    uint64_t before[kWindows * kWindowWords];
    uint64_t windows[kWindows * kWindowWords];
#endif
  };

  __attribute__((noinline)) static void call(Entry * entry) {
    entry->frame = reinterpret_cast<uintptr_t>(__builtin_frame_address(0));
#if defined(__sparc__) && defined(__arch64__)
    windows_zero();
    windows_read(entry->before);
#endif
    entry->fn(entry->arg);
#if defined(__sparc__) && defined(__arch64__)
    windows_read(entry->windows);
#endif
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
#if defined(__sparc__) && defined(__arch64__)
    /* So the frame that makes the call starts with its registers zeroed, and
     * not with what a new thread was given of its parent's. */
    windows_zero();
#endif
    call(entry);
    /* Read after the call, so the room is still there while it runs. */
    (void)exit_room[0];
    return nullptr;
  }

#endif

  static uint64_t word(const unsigned char * p) {
    uint64_t w;
    std::memcpy(&w, p, sizeof w);
    return w;
  }

  std::vector<unsigned char> mem_;
  mutable std::unordered_set<uint64_t> fragments_;
  size_t top_ = 0;
  size_t deepest_ = 0;
  uintptr_t base_ = 0;
#if defined(_WIN32)
  size_t painted_;
  Entry entry_{};
  HANDLE thread_ = nullptr;
  HANDLE go_ = nullptr;
  HANDLE done_ = nullptr;
#endif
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
