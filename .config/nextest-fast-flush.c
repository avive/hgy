// Test runs on macOS only: a full drive flush returns at once.
//
// `File::sync_all` is `fcntl(F_FULLFSYNC)` on macOS, which takes several milliseconds and stops
// every other writer of the volume meanwhile, so parallel tests queue behind one another. This
// library answers that call without the flush. The data is in the kernel's file cache, so another
// process reads it, also after the writer was killed. Only a power cut would lose it, and no test
// can make one: that the drive itself keeps the data is not tested here.
//
// Tests start `hgy` and the server with an emptied environment, which would drop the library, and
// one program that still flushes slows down all others. So the library hands itself on to each
// program that a test starts.
//
// `nextest-fast-flush.sh` builds it and gives it to the test processes alone. No crate links it and
// no build script knows it, so it can't get into a released program.
//
// The same file lives in both workspaces' `.config/` (root and `open/`); keep the two copies identical.
#include <alloca.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define NAME "DYLD_INSERT_LIBRARIES="
extern char **environ;
static char self[1024];

__attribute__((constructor)) static void remember_self(void) {
  const char *path = getenv("DYLD_INSERT_LIBRARIES");
  if (path && strlen(path) + sizeof NAME <= sizeof self) {
    strcpy(self, NAME);
    strcat(self, path);
  }
}

static int fast_flush_fcntl(int fd, int cmd, ...) {
  va_list args;
  va_start(args, cmd);
  void *arg = va_arg(args, void *);
  va_end(args);
  if (cmd == F_FULLFSYNC || cmd == F_BARRIERFSYNC) {
    // A closed descriptor still fails with EBADF, as the real call does.
    return fcntl(fd, F_GETFD) < 0 ? -1 : 0;
  }
  return fcntl(fd, cmd, arg);
}

// `env` with this library added, on the caller's stack: a forked child must not allocate.
#define WITH_SELF(env)                                                                 \
  ({                                                                                   \
    char *const *from = (env);                                                         \
    size_t n = 0;                                                                      \
    int has = self[0] == 0 || from == NULL;                                            \
    for (; !has && from[n]; n++) has = strncmp(from[n], NAME, sizeof NAME - 1) == 0;   \
    char **to = (char **)from;                                                         \
    if (!has) {                                                                        \
      to = alloca((n + 2) * sizeof *to);                                               \
      memcpy(to, from, n * sizeof *to);                                                \
      to[n] = self;                                                                    \
      to[n + 1] = NULL;                                                                \
    }                                                                                  \
    to;                                                                                \
  })

static int spawnp_with_self(pid_t *pid, const char *file, const posix_spawn_file_actions_t *actions,
                            const posix_spawnattr_t *attr, char *const argv[], char *const env[]) {
  return posix_spawnp(pid, file, actions, attr, argv, WITH_SELF(env));
}

// Rust's `Command` sets `environ` in the forked child and then calls this.
static int execvp_with_self(const char *file, char *const argv[]) {
  char **before = environ;
  environ = WITH_SELF(environ);
  int failed = execvp(file, argv);
  environ = before; // it only returns when the program could not start
  return failed;
}

#define REPLACE(mine, theirs) {(const void *)(mine), (const void *)(theirs)}
__attribute__((used, section("__DATA,__interpose"))) static struct {
  const void *replacement;
  const void *original;
} interpose[] = {
    REPLACE(fast_flush_fcntl, fcntl),
    REPLACE(spawnp_with_self, posix_spawnp),
    REPLACE(execvp_with_self, execvp),
};
