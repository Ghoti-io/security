/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * This file is part of Ghoti.io Security.
 *
 * Ghoti.io Security is free software: you can redistribute it and/or modify it
 * under the terms of the GNU Lesser General Public License version 3 as
 * published by the Free Software Foundation.
 *
 * Ghoti.io Security is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
 * or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public
 * License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/**
 * @file
 *
 * The private stack (private_stack.h).
 *
 * Each thread that runs a private-key operation gets a cutil fiber, whose
 * stack is mapped with a guard page below it. The fiber sits in a loop: it
 * runs one operation and yields, and the caller, back on its own stack, wipes
 * the suspended fiber's. It is wiped from outside because leaving a fiber can
 * itself write below it: the dynamic linker, asked for a thread-local
 * variable on the way out, may save every register in a deep frame. Between
 * operations every byte below the loop's own frame is zero, so the lowest byte that is not
 * marks how deep the last operation went, however deep a signal handler took
 * it. Nothing below that is written.
 *
 * Signals:
 * - One delivered during the operation is taken on the private stack, and its
 *   frame is wiped with the rest.
 * - A handler installed with SA_ONSTACK runs on the alternate signal stack,
 *   which the library cannot wipe while the application owns it. So when the
 *   thread has one, the library puts its own in its place for the length of
 *   the call, at least as large, puts the application's back, and wipes its
 *   own.
 * - All signals are blocked from the end of the operation until both stacks
 *   are wiped, across the yield. The wipe reads what it is about to zero, and
 *   a handler run then would save it again.
 *
 * A thread that ends inside a call, by pthread_exit from a signal handler, is
 * unwound back to its own stack without the fiber ever switching. cutil still
 * counts it as running and will not destroy it, so the thread's destructor
 * wipes and unmaps the stacks itself; the small block cutil keeps for the
 * fiber stays allocated.
 *
 * GSEC_PLANT_NO_PRIVATE_WIPE leaves the private stack as the operation did,
 * and GSEC_PLANT_NO_ALT_STACK leaves the application's alternate stack in
 * place, each for check-private-stack to see the test fail.
 */

#if !defined(_WIN32)
/* sigaltstack, sigset_t and MAP_ANONYMOUS under -std=c17. */
#define _DEFAULT_SOURCE
#endif

#include "private_stack.h"

#include <ghoti.io/security/secret.h>

#if GSEC_PRIVATE_STACK

#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

#if defined(__has_include)
#if __has_include(<valgrind/memcheck.h>)
#include <valgrind/memcheck.h>
#define PRIVATE_STACK_MEMCHECK 1
#endif
#endif

#ifndef MAP_ANONYMOUS
#define MAP_ANONYMOUS MAP_ANON
#endif

/* Far more than the deepest operation, RSA's 26 KB, so that a signal handler
 * run during one has room. A multiple of every page size in use. */
#define STACK_BYTES ((size_t)131072)
/* What the library's alternate signal stack is, when the application's is no
 * larger. */
#define ALT_BYTES ((size_t)65536)
/* The unused frame between the loop and the operation. The frames the fiber
 * is suspended in while it is wiped lie in it, above the wiped part, and
 * everything the operation writes lies below it, inside that part. */
#define GAP_BYTES 2048u
/* How far under the loop's frame address the wipe stops: above it are the
 * frames the suspended fiber resumes in, and below it, still within the gap,
 * nothing that the operation wrote. */
#define WIPE_MARGIN 1024u
/* The top of a signal stack, which the kernel writes to before any handler
 * runs on it. Far more than the distance from the top to the first byte of a
 * signal frame that is not zero. */
#define ALT_TOP_BYTES ((size_t)16384)

typedef struct {
  GCU_Fiber * fiber;
  unsigned char * low; /* The lowest byte of the fiber's stack. */
  unsigned char * end; /* One past the highest byte that is wiped. */
  sigset_t before;     /* The mask to restore after the wipe, */
  int blocked;         /* if signals were blocked for it. */
  unsigned char * alt; /* The library's alternate stack, or NULL. */
  size_t alt_size;
  stack_t app_alt; /* The application's, while the library's is in place. */
  int swap_alt;
  private_stack_fn fn;
  void * args;
  GSEC_Result result;
  int ran;
  int done;
} Slot;

static _Thread_local Slot * thread_slot;
/* Set while the thread is in private_stack_run, where a signal handler may
 * look. */
static _Thread_local volatile sig_atomic_t thread_busy;
static _Thread_local unsigned long thread_runs;

static pthread_key_t slot_key;
static pthread_once_t slot_once = PTHREAD_ONCE_INIT;
static int slot_key_made;
static int closed; /* The library is being unloaded, or the process ending. */
static int switched_off; /* private_stack_set_off. */
static int disabled;     /* gsec_private_stack_disable, for good. */

static size_t page_size(void) {
  long page = sysconf(_SC_PAGESIZE);

  return page > 0 ? (size_t)page : (size_t)4096;
}

/* A guard page and then size bytes, or NULL. */
static unsigned char * map_alt(size_t size) {
  size_t page = page_size();
  void * all =
      mmap(NULL, size + page, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

  if (all == MAP_FAILED) {
    return NULL;
  }
  if (mprotect((unsigned char *)all + page, size, PROT_READ | PROT_WRITE) !=
      0) {
    (void)munmap(all, size + page);
    return NULL;
  }
  return (unsigned char *)all + page;
}

static void unmap_alt(Slot * s) {
  if (s->alt != NULL) {
    size_t page = page_size();

    (void)munmap(s->alt - page, s->alt_size + page);
    s->alt = NULL;
    s->alt_size = 0;
  }
}

/* The library's alternate stack, at least as large as the application's. */
static int reserve_alt(Slot * s, size_t app_size) {
  size_t page = page_size();
  size_t want = app_size > ALT_BYTES ? app_size : ALT_BYTES;

  if (s->alt != NULL && s->alt_size >= want) {
    return 1;
  }
  if (want > SIZE_MAX - 2 * page) {
    return 0;
  }
  want = (want + page - 1) / page * page;
  unmap_alt(s);
  s->alt = map_alt(want);
  s->alt_size = s->alt != NULL ? want : 0;
  return s->alt != NULL;
}

/* Zero from the lowest byte of [low, end) that is not zero up to end. Words
 * that are zero already are only read, so a stack that was never used stays
 * unbacked. The reads go past what the compiler knows to be live, hence no
 * AddressSanitizer here. */
typedef uint64_t __attribute__((may_alias)) wipe_word;
/* Two words, which targets with vector registers read in one instruction. */
typedef uint64_t __attribute__((vector_size(16), may_alias)) wipe_pair;

GSEC_OUT_OF_LINE __attribute__((no_sanitize_address)) static void wipe_used(
    unsigned char * low, unsigned char * end) {
  const wipe_word * p = (const wipe_word *)(void *)low;
  const wipe_word * stop = (const wipe_word *)(void *)end;
  volatile wipe_word * q;

#if defined(PRIVATE_STACK_MEMCHECK)
  /* What is below the stack pointer is out of bounds to memcheck, and what a
   * secret left there is undefined to it in the constant-time gate. */
  (void)VALGRIND_MAKE_MEM_DEFINED(low, (size_t)(end - low));
#endif
  /* 128 bytes a turn: most of a stack is zero, and this is the part of the
   * work that every call pays for. */
  while (p + 16 <= stop) {
    const wipe_pair * b = (const wipe_pair *)(const void *)p;
    wipe_pair any =
        b[0] | b[1] | b[2] | b[3] | b[4] | b[5] | b[6] | b[7];

    if ((any[0] | any[1]) != 0) {
      break;
    }
    p += 16;
  }
  for (q = (volatile wipe_word *)(uintptr_t)p;
      (volatile wipe_word *)q < (volatile const wipe_word *)stop; q++) {
    *q = 0;
  }
}

/* Wipe the library's alternate stack, if a signal was taken on it. The kernel
 * starts at the top, so a top that is all zero says that nothing has run there
 * since the last wipe, and the rest, which is as large as the program's stack,
 * need not be read. */
__attribute__((no_sanitize_address)) static void wipe_alt(Slot * s) {
  size_t top = s->alt_size < ALT_TOP_BYTES ? s->alt_size : ALT_TOP_BYTES;
  const volatile wipe_word * p =
      (const volatile wipe_word *)(void *)(s->alt + s->alt_size - top);
  uint64_t any = 0;
  size_t i;

#if defined(PRIVATE_STACK_MEMCHECK)
  (void)VALGRIND_MAKE_MEM_DEFINED(s->alt + s->alt_size - top, top);
#endif
  for (i = 0; i < top / sizeof *p; i++) {
    any |= p[i];
  }
  if (any != 0) {
    wipe_used(s->alt, s->alt + s->alt_size);
  }
}

/* The operation, in frames that start below a gap. */
GSEC_OUT_OF_LINE static void run_operation(Slot * s) {
  volatile unsigned char gap[GAP_BYTES];

  gap[0] = 0;
  gap[GAP_BYTES - 1] = 0;
  s->result = s->fn(s->args);
  /* Read after the call, so that the gap is still a frame during it. */
  (void)gap[0];
}

/* One call, on the private stack. */
GSEC_OUT_OF_LINE static void serve(Slot * s) {
  sigset_t all;
  stack_t ours;

  s->ran = 0;
  if (s->swap_alt) {
    ours.ss_sp = s->alt;
    ours.ss_size = s->alt_size;
    /* Keeps SS_AUTODISARM, and the like, as the application had it. */
    ours.ss_flags = s->app_alt.ss_flags & ~(SS_DISABLE | SS_ONSTACK);
    if (sigaltstack(&ours, NULL) != 0) {
      return;
    }
  }
  run_operation(s);
  s->ran = 1;

  (void)sigfillset(&all);
  s->blocked = pthread_sigmask(SIG_BLOCK, &all, &s->before) == 0;
  if (s->swap_alt) {
    (void)sigaltstack(&s->app_alt, NULL);
    wipe_alt(s);
  }
  /* The operation and the wipe left secrets in the registers, and switching
   * away may save them on the caller's stack. */
  (void)registers_clear_then(GSEC_OK);
}

/* The suspended fiber's stack, from the caller's. */
static void wipe_suspended(Slot * s) {
#if !defined(GSEC_PLANT_NO_PRIVATE_WIPE)
  wipe_used(s->low, s->end);
#endif
  if (s->blocked) {
    (void)registers_clear_then(GSEC_OK);
    (void)pthread_sigmask(SIG_SETMASK, &s->before, NULL);
    s->blocked = 0;
  }
}

static void slot_loop(void * arg) {
  Slot * s = (Slot *)arg;
  uintptr_t page = (uintptr_t)page_size();
  /* The fiber's stack is whole pages with its top page-aligned, and this
   * frame is within a page of the top. cutil has no call that says where a
   * fiber's stack is. */
  uintptr_t top =
      ((uintptr_t)__builtin_frame_address(0) + page - 1) & ~(page - 1);

  s->low = (unsigned char *)(top - STACK_BYTES);
  s->end = (unsigned char *)(
      ((uintptr_t)__builtin_frame_address(0) - WIPE_MARGIN) & ~(uintptr_t)63);
  for (;;) {
    serve(s);
    s->done = 1;
    (void)gcu_fiber_yield();
  }
}

/* A fiber that cutil counts as running, and that the thread has left for good:
 * its stacks are wiped and unmapped here. Nothing can be done from one of them
 * (musl runs a thread's destructors where pthread_exit was called). */
static void slot_abandon(Slot * s) {
  uintptr_t here = (uintptr_t)__builtin_frame_address(0);
  size_t page = page_size();
  stack_t now;
  sigset_t all;
  sigset_t before;

  if (s->low == NULL || sigaltstack(NULL, &now) != 0 ||
      (now.ss_flags & SS_ONSTACK) != 0 ||
      (here >= (uintptr_t)s->low && here < (uintptr_t)s->low + STACK_BYTES)) {
    return;
  }
  (void)sigfillset(&all);
  (void)pthread_sigmask(SIG_BLOCK, &all, &before);
  if (s->alt != NULL) {
    if ((now.ss_flags & SS_DISABLE) == 0 && now.ss_sp == (void *)s->alt) {
      (void)sigaltstack(&s->app_alt, NULL);
    }
    wipe_alt(s);
    unmap_alt(s);
  }
  wipe_used(s->low, s->low + STACK_BYTES);
  (void)munmap(s->low - page, STACK_BYTES + page);
  (void)registers_clear_then(GSEC_OK);
  (void)pthread_sigmask(SIG_SETMASK, &before, NULL);
  free(s);
}

static void slot_free(Slot * s) {
  if (gcu_fiber_destroy(s->fiber) != GCU_FIBER_OK) {
    slot_abandon(s);
    return;
  }
  unmap_alt(s);
  free(s);
}

/* The slot is taken from the thread before it is freed, and a handler run
 * meanwhile that calls in stays where it is. */
static void thread_slot_drop(void) {
  sig_atomic_t was = thread_busy;
  Slot * s;

  thread_busy = 1;
  __atomic_signal_fence(__ATOMIC_SEQ_CST);
  s = thread_slot;
  thread_slot = NULL;
  if (s != NULL) {
    slot_free(s);
  }
  __atomic_signal_fence(__ATOMIC_SEQ_CST);
  thread_busy = was;
}

static void slot_at_thread_exit(void * p) {
  thread_slot = (Slot *)p;
  thread_slot_drop();
}

static void make_key(void) {
  slot_key_made = pthread_key_create(&slot_key, slot_at_thread_exit) == 0;
}

/* The thread's slot, made if it has none. NULL when it cannot be. */
static Slot * slot_get(void) {
  Slot * s = thread_slot;

  if (s != NULL) {
    return s;
  }
  if (__atomic_load_n(&closed, __ATOMIC_RELAXED) ||
      pthread_once(&slot_once, make_key) != 0 || !slot_key_made) {
    return NULL;
  }
  s = (Slot *)calloc(1, sizeof *s);
  if (s == NULL) {
    return NULL;
  }
  if (gcu_fiber_create(&s->fiber, slot_loop, s, STACK_BYTES, NULL) !=
      GCU_FIBER_OK) {
    free(s);
    return NULL;
  }
  if (pthread_setspecific(slot_key, s) != 0) {
    slot_free(s);
    return NULL;
  }
  thread_slot = s;
  return s;
}

/* A thread that outlives the library must not be handed to a destructor that
 * is no longer mapped. The stacks of other threads are left mapped, all of
 * them wiped. */
__attribute__((destructor)) void private_stack_close(void) {
  if (__atomic_exchange_n(&closed, 1, __ATOMIC_RELAXED) || !slot_key_made) {
    return;
  }
  if (!thread_busy) {
    thread_slot_drop();
  }
  (void)pthread_key_delete(slot_key);
}

/* The slot ready for a call, or NULL: the caller then stays on its stack. */
static Slot * slot_ready(void) {
  Slot * s = slot_get();

  if (s == NULL || sigaltstack(NULL, &s->app_alt) != 0 ||
      (s->app_alt.ss_flags & SS_ONSTACK) != 0) {
    /* On the alternate stack: a handler with SA_ONSTACK delivered while this
     * thread ran on another stack would be given the top of it again, over
     * the frames the caller is in. */
    return NULL;
  }
  s->swap_alt = (s->app_alt.ss_flags & SS_DISABLE) == 0;
#if defined(GSEC_PLANT_NO_ALT_STACK)
  s->swap_alt = 0;
#endif
  if (s->swap_alt && !reserve_alt(s, s->app_alt.ss_size)) {
    return NULL;
  }
  return s;
}

static int off(void) {
  return __atomic_load_n(&disabled, __ATOMIC_RELAXED) ||
      __atomic_load_n(&switched_off, __ATOMIC_RELAXED);
}

int private_stack_in_place(void) {
  return off() || thread_busy;
}

GSEC_Result private_stack_run(private_stack_fn fn, void * args) {
  GSEC_Result result = GSEC_ERR_INTERNAL;
  Slot * s;
  int cancel;
  int ran = 0;

  if (private_stack_in_place()) {
    return fn(args);
  }
  thread_busy = 1;
  __atomic_signal_fence(__ATOMIC_SEQ_CST);
  s = slot_ready();
  if (s != NULL) {
    /* Cancellation unwinds, and nothing unwinds past a fiber's first
     * frame. It stays pending until the call is over. */
    (void)pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &cancel);
    s->fn = fn;
    s->args = args;
    s->done = 0;
    s->ran = 0;
    /* An allocator of the application's that yields has its yield return. */
    while (!s->done && gcu_fiber_switch_to(s->fiber) == GCU_FIBER_OK) {
    }
    ran = s->ran;
    result = s->result;
    if (ran) {
      wipe_suspended(s);
    }
    (void)pthread_setcancelstate(cancel, &cancel);
  }
  if (ran) {
    thread_runs++;
  }
  __atomic_signal_fence(__ATOMIC_SEQ_CST);
  thread_busy = 0;
  return ran ? result : fn(args);
}

GSEC_Result private_stack_prepare(void) {
  Slot * s;
  GSEC_Result result = GSEC_OK;

  if (off()) {
    return GSEC_ERR_UNSUPPORTED;
  }
  if (thread_busy) {
    return GSEC_OK; /* The thread is on it, or has been refused it. */
  }
  thread_busy = 1;
  __atomic_signal_fence(__ATOMIC_SEQ_CST);
  s = slot_get();
  if (s == NULL) {
    result = GSEC_ERR_OOM;
  }
  else {
    stack_t app;

    if (sigaltstack(NULL, &app) == 0 && (app.ss_flags & SS_DISABLE) == 0 &&
        !reserve_alt(s, app.ss_size)) {
      result = GSEC_ERR_OOM;
    }
  }
  __atomic_signal_fence(__ATOMIC_SEQ_CST);
  thread_busy = 0;
  return result;
}

void private_stack_set_off(int value) {
  __atomic_store_n(&switched_off, value, __ATOMIC_RELAXED);
}

static void disable(void) {
  __atomic_store_n(&disabled, 1, __ATOMIC_RELAXED);
}

unsigned long private_stack_runs(void) {
  return thread_runs;
}

int private_stack_ranges(const unsigned char ** stack, size_t * stack_size,
    const unsigned char ** alt, size_t * alt_size) {
  const Slot * s = thread_slot;

  if (s == NULL) {
    return 0;
  }
  *stack = s->low;
  *stack_size = s->low != NULL ? (size_t)(s->end - s->low) : 0;
  *alt = s->alt;
  *alt_size = s->alt_size;
  return 1;
}

#else

GSEC_Result private_stack_run(private_stack_fn fn, void * args) {
  return fn(args);
}

int private_stack_in_place(void) {
  return 1;
}

GSEC_Result private_stack_prepare(void) {
  return GSEC_ERR_UNSUPPORTED;
}

void private_stack_set_off(int value) {
  (void)value;
}

static void disable(void) {
}

unsigned long private_stack_runs(void) {
  return 0;
}

int private_stack_ranges(const unsigned char ** stack, size_t * stack_size,
    const unsigned char ** alt, size_t * alt_size) {
  (void)stack;
  (void)stack_size;
  (void)alt;
  (void)alt_size;
  return 0;
}

#endif

/* The public functions are here, and not with the rest of
 * ghoti.io/security/secret.h, so that a program linked with the archive that
 * calls none of this takes in neither this file nor cutil's fibers. */

GSEC_Result gsec_private_stack_prepare(void) {
  return private_stack_prepare();
}

GSEC_Result gsec_private_stack_disable(void) {
  disable();
  return GSEC_OK;
}
