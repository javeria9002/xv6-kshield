// K-SHIELD security manager. Everything here runs in kernel mode.
#include "types.h"
#include "param.h"
#include "riscv.h"
#include "spinlock.h"
#include "sleeplock.h"
#include "fs.h"
#include "file.h"
#include "stat.h"
#include "proc.h"
#include "defs.h"
#include "kshield.h"

struct user {
  int used;
  int role;
  char name[KS_NAME];
  char pass[KS_NAME];
};

// The policy lives in kernel memory, so user programs cannot touch it.
static struct spinlock kslock;
static struct user users[KS_MAXUSER];

// Runs once at boot: creates the built-in admin.
void
kshield_init(void)
{
  initlock(&kslock, "kshield");
  users[0].used = 1;
  users[0].role = KS_ADMIN;
  safestrcpy(users[0].name, "admin", KS_NAME);
  safestrcpy(users[0].pass, "admin123", KS_NAME);
}

// Find a user by name. Caller holds kslock.
static int
finduser(char *name)
{
  for (int i = 0; i < KS_MAXUSER; i++)
    if (users[i].used && strncmp(users[i].name, name, KS_NAME) == 0)
      return i;
  return -1;
}

// ks_login(name, password): the only way to gain an identity.
uint64
sys_ks_login(void)
{
  char name[KS_NAME], pass[KS_NAME];
  int u;

  if (argstr(0, name, KS_NAME) < 0 || argstr(1, pass, KS_NAME) < 0)
    return -1;
  acquire(&kslock);
  u = finduser(name);
  if (u >= 0 && strncmp(users[u].pass, pass, KS_NAME) != 0)
    u = -1;
  release(&kslock);
  if (u < 0)
    return -1;
  myproc()->uid = u;
  return 0;
}

// ks_whoami(buf): copy the user name to buf, return the role.
uint64
sys_ks_whoami(void)
{
  uint64 addr;
  struct proc *p = myproc();

  argaddr(0, &addr);
  if (p->uid == KS_NOBODY)
    return -1;
  if (copyout(p->pagetable, p->sz, addr, users[p->uid].name, KS_NAME) < 0)
    return -1;
  return users[p->uid].role;
}
