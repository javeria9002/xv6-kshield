// Shared by the kernel and user programs.
#define KS_NOBODY   -1    // not logged in
#define KS_NAME     16
#define KS_MAXUSER  8
#define KS_ADMIN    1
#define KS_EMPLOYEE 2
#define KS_MAXRULE  48
#define KS_MAXLOG   64
#define KS_READ     1
#define KS_WRITE    2
#define KS_DELETE   4

struct ks_rule {          // one protected file
  int used;
  int system;             // system program: all may read, only admin may change
  uint dev, inum;         // identifies the file itself, not its name
  char name[KS_NAME];
  int perm[KS_MAXUSER];   // permission bits for each user
};

struct ks_event {         // one audit log entry
  int seq;
  int allowed;
  char user[KS_NAME];
  char action[KS_NAME];
  char target[KS_NAME];
};

struct ks_info {          // one row of "kshield status"
  char file[KS_NAME];
  char user[KS_NAME];
  int perm;
};
