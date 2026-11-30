/*
 * Behavioural taint tests for the 13 evaluated functions.
 *
 * Every input (pointer values, buffer bytes, scalar arguments) gets its own
 * label bit, the function is called, and the resulting labels of the return
 * value and of written memory are printed as:
 *
 *     CHECK <function> <check-name> <expected> <got>
 *
 * Expected values are LLVM DFSan's behaviour with strict_data_dependencies=0
 * (see ground_truth/llvm_dfsan.json). atoi has no LLVM wrapper, so its
 * expectation follows LLVM's strtol wrapper (label of the bytes parsed).
 *
 * Build modes:
 *   -DWRAPPED   call my_<fn>, routed through generated __dfsw_my_<fn> wrappers
 *   (default)   call the libc function directly, i.e. LLVM's own wrappers
 */
#define _GNU_SOURCE
#include <sanitizer/dfsan_interface.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <unistd.h>
#include <sys/socket.h>

#ifdef WRAPPED
#include "shims.h"
#define F(name) my_##name
#else
#define F(name) name
#endif

/* One bit per input; DFSan (LLVM >= 13) unions labels with bitwise OR. */
enum { L_DSTP = 1, L_SRCP = 2, L_N = 4, L_SRCB = 8, L_DSTB = 16, L_SRCB2 = 32, L_EXTRA = 64 };

#define LABEL_VAR(v, l) dfsan_set_label((l), &(v), sizeof(v))
#define BYTE(p) dfsan_read_label((p), 1)

static void check(const char *fn, const char *name, dfsan_label want, dfsan_label got) {
  printf("CHECK %s %s %u %u\n", fn, name, (unsigned)want, (unsigned)got);
}

static void t_memcpy(void) {
  char src[8] = "abcdefg", dst[8] = {0};
  void *d = dst; const void *s = src; size_t n = 8;
  dfsan_set_label(L_DSTB, dst, 8);
  dfsan_set_label(L_SRCB, src, 4);
  dfsan_set_label(L_SRCB2, src + 4, 4);
  LABEL_VAR(d, L_DSTP); LABEL_VAR(s, L_SRCP); LABEL_VAR(n, L_N);
  void *r = F(memcpy)(d, s, n);
  check("memcpy", "ret", L_DSTP, dfsan_get_label((long)r));
  check("memcpy", "dst[0]", L_SRCB, BYTE(dst));
  check("memcpy", "dst[5]", L_SRCB2, BYTE(dst + 5));
}

static void t_cmp(const char *fn, int which) {
  /* differ at index 3; bytes 4..5 lie past the first difference */
  char a[6] = {'a', 'b', 'c', 'X', 'p', 'q'}, b[6] = {'a', 'b', 'c', 'Y', 'p', 'q'};
  const void *p1 = a, *p2 = b; size_t n = 6;
  dfsan_set_label(L_SRCB, a, 4);
  dfsan_set_label(L_SRCB2, b, 4);
  dfsan_set_label(L_EXTRA, a + 4, 2);
  LABEL_VAR(p1, L_DSTP); LABEL_VAR(p2, L_SRCP); LABEL_VAR(n, L_N);
  int r = which ? F(bcmp)(p1, p2, n) : F(memcmp)(p1, p2, n);
  check(fn, "ret", L_SRCB | L_SRCB2, dfsan_get_label(r));
}

static void t_strcpy(void) {
  char src[8] = "abc", dst[8];
  memset(dst, 'z', 8);
  char *d = dst; const char *s = src;
  dfsan_set_label(L_DSTB, dst, 8);
  dfsan_set_label(L_SRCB, src, 2);
  dfsan_set_label(L_SRCB2, src + 2, 1);
  LABEL_VAR(d, L_DSTP); LABEL_VAR(s, L_SRCP);
  char *r = F(strcpy)(d, s);
  check("strcpy", "ret", L_DSTP, dfsan_get_label((long)r));
  check("strcpy", "dst[0]", L_SRCB, BYTE(dst));
  check("strcpy", "dst[2]", L_SRCB2, BYTE(dst + 2));
  check("strcpy", "dst[5]-untouched", L_DSTB, BYTE(dst + 5));
}

static void t_strncpy(void) {
  char src[8] = "ab", dst[8];
  memset(dst, 'z', 8);
  char *d = dst; const char *s = src; size_t n = 6;
  dfsan_set_label(L_DSTB, dst, 8);
  dfsan_set_label(L_SRCB, src, 3);
  LABEL_VAR(d, L_DSTP); LABEL_VAR(s, L_SRCP); LABEL_VAR(n, L_N);
  char *r = F(strncpy)(d, s, n);
  check("strncpy", "ret", L_DSTP, dfsan_get_label((long)r));
  check("strncpy", "dst[0]", L_SRCB, BYTE(dst));
  check("strncpy", "dst[4]-padding", 0, BYTE(dst + 4));
  check("strncpy", "dst[6]-untouched", L_DSTB, BYTE(dst + 6));
}

static void t_strcat(void) {
  char dst[16] = "xy", src[8] = "ab";
  char *d = dst; const char *s = src;
  dfsan_set_label(L_DSTB, dst, 16);
  dfsan_set_label(L_SRCB, src, 3);
  LABEL_VAR(d, L_DSTP); LABEL_VAR(s, L_SRCP);
  char *r = F(strcat)(d, s);
  check("strcat", "ret", L_DSTP, dfsan_get_label((long)r));
  check("strcat", "dst[0]-kept", L_DSTB, BYTE(dst));
  check("strcat", "dst[2]", L_SRCB, BYTE(dst + 2));
  check("strcat", "dst[3]", L_SRCB, BYTE(dst + 3));
}

static void t_strncat(void) {
  char dst[16] = "xy", src[8] = "abcd";
  char *d = dst; const char *s = src; size_t n = 2;
  dfsan_set_label(L_DSTB, dst, 16);
  dfsan_set_label(L_SRCB, src, 5);
  LABEL_VAR(d, L_DSTP); LABEL_VAR(s, L_SRCP); LABEL_VAR(n, L_N);
  char *r = F(strncat)(d, s, n);
  check("strncat", "ret", L_DSTP, dfsan_get_label((long)r));
  check("strncat", "dst[0]-kept", L_DSTB, BYTE(dst));
  check("strncat", "dst[2]", L_SRCB, BYTE(dst + 2));
  check("strncat", "dst[3]", L_SRCB, BYTE(dst + 3));
}

static void t_strlen(void) {
  char s[8] = "abc";
  const char *p = s;
  dfsan_set_label(L_SRCB, s, 4);
  dfsan_set_label(L_EXTRA, s + 5, 2); /* past the terminator */
  LABEL_VAR(p, L_SRCP);
  size_t r = F(strlen)(p);
  check("strlen", "ret", L_SRCB, dfsan_get_label(r));
}

static void t_strnlen(void) {
  char s[8] = "abcdef";
  const char *p = s; size_t maxlen = 3;
  dfsan_set_label(L_SRCB, s, 3);
  dfsan_set_label(L_EXTRA, s + 3, 4); /* beyond maxlen */
  LABEL_VAR(p, L_SRCP); LABEL_VAR(maxlen, L_N);
  size_t r = F(strnlen)(p, maxlen);
  check("strnlen", "ret", L_SRCB | L_N, dfsan_get_label(r));
}

static void t_atoi(void) {
  char s[8] = "42";
  const char *p = s;
  dfsan_set_label(L_SRCB, s, 3);
  LABEL_VAR(p, L_SRCP);
  int r = F(atoi)(p);
  check("atoi", "ret", L_SRCB, dfsan_get_label(r));
}

static void t_isdigit(void) {
  int c = '7';
  LABEL_VAR(c, L_N);
  int r = F(isdigit)(c);
  check("isdigit", "ret", L_N, dfsan_get_label(r));
}

static void t_malloc(void) {
  size_t size = 16;
  LABEL_VAR(size, L_N);
  char *r = F(malloc)(size);
  check("malloc", "ret", 0, dfsan_get_label((long)r));
  check("malloc", "mem[0]", 0, BYTE(r));
  free(r);
}

static void t_recvmmsg(void) {
  int sv[2];
  if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0) { perror("socketpair"); return; }
  write(sv[1], "hi", 2);
  write(sv[1], "yo", 2);
  char buf[2][8];
  struct iovec iov[2];
  struct mmsghdr msgs[2];
  memset(msgs, 0, sizeof msgs);
  for (int i = 0; i < 2; ++i) {
    iov[i].iov_base = buf[i]; iov[i].iov_len = sizeof buf[i];
    msgs[i].msg_hdr.msg_iov = &iov[i]; msgs[i].msg_hdr.msg_iovlen = 1;
  }
  dfsan_set_label(L_DSTB, buf, sizeof buf);       /* stale taint in buffers */
  dfsan_set_label(L_EXTRA, msgs, sizeof msgs);
  int fd = sv[0]; unsigned vlen = 2;
  LABEL_VAR(fd, L_N); LABEL_VAR(vlen, L_SRCP);
  int r = F(recvmmsg)(fd, msgs, vlen, MSG_DONTWAIT, NULL);
  check("recvmmsg", "ret", 0, dfsan_get_label(r));
  check("recvmmsg", "buf0[0]", 0, BYTE(buf[0]));
  check("recvmmsg", "buf1[1]", 0, BYTE(buf[1] + 1));
  check("recvmmsg", "msg_len", 0, dfsan_read_label(&msgs[0].msg_len, sizeof msgs[0].msg_len));
  close(sv[0]); close(sv[1]);
}

int main(void) {
  t_memcpy();
  t_cmp("bcmp", 1);
  t_recvmmsg();
  t_strncpy();
  t_atoi();
  t_strlen();
  t_strcat();
  t_cmp("memcmp", 0);
  t_strnlen();
  t_strncat();
  t_malloc();
  t_strcpy();
  t_isdigit();
  return 0;
}
