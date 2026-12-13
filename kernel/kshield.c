//K-SHIELD security manager. Everything here runs in kernel mode.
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

static int
isadmin(void)
{
  int u = myproc()->uid;
  return u != KS_NOBODY && users[u].role == KS_ADMIN;
}

static struct ks_rule rules[KS_MAXRULE];
static struct ks_event events[KS_MAXLOG];
static int nevents;

// Add one entry to the audit log (oldest entries are overwritten).
static void
ks_log(char *action, char *target, int allowed)
{
  int u = myproc()->uid;
  acquire(&kslock);
  struct ks_event *e = &events[nevents % KS_MAXLOG];
  e->seq = ++nevents;
  e->allowed = allowed;
  safestrcpy(e->user, u == KS_NOBODY ? "nobody" : users[u].name, KS_NAME);
  safestrcpy(e->action, action, KS_NAME);
  safestrcpy(e->target, target, KS_NAME);
  release(&kslock);
}

// Every management call starts here.
static int
need_admin(char *action)
{
  if (isadmin())
    return 0;
  ks_log(action, "-", 0);
  printk("K-SHIELD: ACCESS DENIED, admin privileges required\n");
  return -1;
}

// Caller holds kslock.
static struct ks_rule *
findrule(uint dev, uint inum)
{
  for (int i = 0; i < KS_MAXRULE; i++)
    if (rules[i].used && rules[i].dev == dev && rules[i].inum == inum)
      return &rules[i];
  return 0;
}

// Turn a path into the file's identity. Only ordinary files qualify.
static int
lookup(char *path, uint *dev, uint *inum)
{
  struct inode *ip;
  int ok;

  begin_op();
  if ((ip = namei(path)) == 0) {
    end_op();
    return -1;
  }
  ilock(ip);
  ok = ip->type == T_FILE || ip->type == T_DEVICE;
  *dev = ip->dev;
  *inum = ip->inum;
  iunlockput(ip);
  end_op();
  return ok ? 0 : -1;
}

static int
addrule(char *path, int system)
{
  uint dev, inum;
  int r = -1;

  if (lookup(path, &dev, &inum) < 0)
    return -1;
  acquire(&kslock);
  if (findrule(dev, inum)) {
    r = 0;                              // already protected
  } else {
    for (int i = 0; i < KS_MAXRULE; i++) {
      if (!rules[i].used) {
        memset(&rules[i], 0, sizeof(rules[i]));
        rules[i].used = 1;
        rules[i].system = system;
        rules[i].dev = dev;
        rules[i].inum = inum;
        safestrcpy(rules[i].name, path, KS_NAME);
        r = 0;
        break;
      }
    }
  }
  release(&kslock);
  return r;
}

// Called once at boot, after the file system is ready.
void
kshield_protect_system(void)
{
  static char *sys[] = {
    "init", "login", "sh", "kshield", "cat", "echo", "ls", "rm", "ln",
    "mkdir", "kill", "grep", "wc",
  };
  for (int i = 0; i < NELEM(sys); i++)
    addrule(sys[i], 1);
}

// The heart of the project: may the current process do `want` to this file?
// Returns 0 to allow and -1 to deny. The caller holds ip's lock.
int
ks_check(struct inode *ip, int want)
{
  int u = myproc()->uid;
  int system, ok;
  char name[KS_NAME];
  char *action = (want & KS_DELETE) ? "delete"
                 : (want & KS_WRITE) ? "write" : "read";

  acquire(&kslock);
  struct ks_rule *r = findrule(ip->dev, ip->inum);
  if (r == 0) {                          // not protected
    release(&kslock);
    return 0;
  }
  system = r->system;
  safestrcpy(name, r->name, KS_NAME);
  if (isadmin())
    ok = 1;
  else if (system)                       // everyone may run and read programs
    ok = want == KS_READ;
  else
    ok = u != KS_NOBODY && (r->perm[u] & want) == want;
  release(&kslock);

  if (!system || !ok)
    ks_log(action, name, ok);
  if (!ok)
    printk("K-SHIELD: ACCESS DENIED (%s %s)\n", action, name);
  else if (!system && !isadmin())
    printk("K-SHIELD: access granted (%s %s)\n", action, name);
  return ok ? 0 : -1;
}

// A file was deleted for good: drop its rule so a new file that reuses
// the same inode number does not inherit it.
void
ks_forget(uint dev, uint inum)
{
  acquire(&kslock);
  struct ks_rule *r = findrule(dev, inum);
  if (r)
    r->used = 0;
  release(&kslock);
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
  ks_log("login", name, u >= 0);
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

uint64
sys_ks_useradd(void)
{
  char name[KS_NAME], pass[KS_NAME];
  int role, r = -1;

  if (argstr(0, name, KS_NAME) < 0 || argstr(1, pass, KS_NAME) < 0)
    return -1;
  argint(2, &role);
  if (need_admin("useradd") < 0)
    return -1;
  if (name[0] == 0 || (role != KS_ADMIN && role != KS_EMPLOYEE))
    return -1;
  acquire(&kslock);
  if (finduser(name) < 0) {
    for (int i = 0; i < KS_MAXUSER; i++) {
      if (!users[i].used) {
        users[i].used = 1;
        users[i].role = role;
        safestrcpy(users[i].name, name, KS_NAME);
        safestrcpy(users[i].pass, pass, KS_NAME);
        r = 0;
        break;
      }
    }
  }
  release(&kslock);
  ks_log("useradd", name, r == 0);
  return r;
}

uint64
sys_ks_setrole(void)
{
  char name[KS_NAME];
  int role, u;

  if (argstr(0, name, KS_NAME) < 0)
    return -1;
  argint(1, &role);
  if (need_admin("setrole") < 0)
    return -1;
  if (role != KS_ADMIN && role != KS_EMPLOYEE)
    return -1;
  acquire(&kslock);
  u = finduser(name);
  if (u > 0)                   // the built-in admin cannot be demoted
    users[u].role = role;
  release(&kslock);
  ks_log("setrole", name, u > 0);
  return u > 0 ? 0 : -1;
}

uint64
sys_ks_protect(void)
{
  char path[MAXPATH];
  int r;

  if (argstr(0, path, MAXPATH) < 0 || need_admin("protect") < 0)
    return -1;
  r = addrule(path, 0);
  ks_log("protect", path, r == 0);
  return r;
}

uint64
sys_ks_unprotect(void)
{
  char path[MAXPATH];
  uint dev, inum;
  int r = -1;

  if (argstr(0, path, MAXPATH) < 0 || need_admin("unprotect") < 0)
    return -1;
  if (lookup(path, &dev, &inum) == 0) {
    acquire(&kslock);
    struct ks_rule *rule = findrule(dev, inum);
    if (rule && !rule->system) {
      rule->used = 0;
      r = 0;
    }
    release(&kslock);
  }
  ks_log("unprotect", path, r == 0);
  return r;
}

// Shared by grant and revoke.
static int
change_perm(int grant)
{
  char name[KS_NAME], path[MAXPATH];
  int perm, u, r = -1;
  uint dev, inum;
  char *action = grant ? "grant" : "revoke";

  if (argstr(0, name, KS_NAME) < 0 || argstr(1, path, MAXPATH) < 0)
    return -1;
  argint(2, &perm);
  if (need_admin(action) < 0)
    return -1;
  if (perm != KS_READ && perm != KS_WRITE && perm != KS_DELETE)
    return -1;
  if (lookup(path, &dev, &inum) == 0) {
    acquire(&kslock);
    u = finduser(name);
    struct ks_rule *rule = findrule(dev, inum);
    if (u >= 0 && rule && !rule->system) {
      if (grant)
        rule->perm[u] |= perm;
      else
        rule->perm[u] &= ~perm;
      r = 0;
    }
    release(&kslock);
  }
  ks_log(action, path, r == 0);
  return r;
}

uint64
sys_ks_grant(void)
{
  return change_perm(1);
}

uint64
sys_ks_revoke(void)
{
  return change_perm(0);
}

// ks_status(index, info): fill in row `index`; return -1 past the end.
uint64
sys_ks_status(void)
{
  int want, n = 0, found = 0;
  uint64 addr;
  struct ks_info info;
  struct proc *p = myproc();

  argint(0, &want);
  argaddr(1, &addr);
  if (need_admin("status") < 0)
    return -1;
  memset(&info, 0, sizeof(info));
  acquire(&kslock);
  for (int i = 0; i < KS_MAXRULE && !found; i++) {
    if (!rules[i].used || rules[i].system)
      continue;
    for (int u = 0; u < KS_MAXUSER; u++) {
      if (!users[u].used)
        continue;
      if (n++ == want) {
        safestrcpy(info.file, rules[i].name, KS_NAME);
        safestrcpy(info.user, users[u].name, KS_NAME);
        info.perm = users[u].role == KS_ADMIN
                    ? KS_READ | KS_WRITE | KS_DELETE : rules[i].perm[u];
        found = 1;
        break;
      }
    }
  }
  release(&kslock);
  if (!found || copyout(p->pagetable, p->sz, addr, (char *)&info, sizeof(info)) < 0)
    return -1;
  return 0;
}

// ks_audit(index, event): copy the index-th oldest log entry.
uint64
sys_ks_audit(void)
{
  int i, first;
  uint64 addr;
  struct ks_event e;
  struct proc *p = myproc();

  argint(0, &i);
  argaddr(1, &addr);
  if (need_admin("audit") < 0)
    return -1;
  acquire(&kslock);
  first = nevents > KS_MAXLOG ? nevents - KS_MAXLOG : 0;
  if (i < 0 || first + i >= nevents) {
    release(&kslock);
    return -1;
  }
  e = events[(first + i) % KS_MAXLOG];
  release(&kslock);
  if (copyout(p->pagetable, p->sz, addr, (char *)&e, sizeof(e)) < 0)
    return -1;
  return 0;
}

// May the current process kill process `pid`, which belongs to `owner`?
int
ks_maykill(int pid, int owner)
{
  int ok = pid != 1 && (isadmin() || owner == myproc()->uid);
  if (!ok) {
    ks_log("kill", pid == 1 ? "init" : "process", 0);
    printk("K-SHIELD: ACCESS DENIED (kill %d)\n", pid);
  }
  return ok;
}

// ks_hide(on): hide what is typed behind * characters.
uint64
sys_ks_hide(void)
{
  int on;

  argint(0, &on);
  consolehide(on);
  return 0;
}
