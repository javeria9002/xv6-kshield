#include "kernel/types.h"
#include "kernel/kshield.h"
#include "user/user.h"

static void
usage(void)
{
  printf("usage: kshield whoami\n");
  printf("       kshield useradd NAME PASSWORD [employee|admin]\n");
  printf("       kshield setrole NAME employee|admin\n");
  printf("       kshield protect|unprotect FILE\n");
  printf("       kshield grant|revoke NAME FILE read|write|delete\n");
  printf("       kshield status | audit\n");
  exit(1);
}

static void
whoami(void)
{
  char name[KS_NAME];
  int role = ks_whoami(name);
  if (role < 0)
    printf("not logged in\n");
  else
    printf("user: %s  role: %s\n", name, role == KS_ADMIN ? "admin" : "employee");
}

static void
result(int r, char *ok)
{
  printf("%s\n", r == 0 ? ok : "Operation failed");
}

static int
role(char *s)
{
  if (strcmp(s, "admin") == 0)
    return KS_ADMIN;
  if (strcmp(s, "employee") == 0)
    return KS_EMPLOYEE;
  usage();
  return 0;
}

static int
perm(char *s)
{
  if (strcmp(s, "read") == 0)
    return KS_READ;
  if (strcmp(s, "write") == 0)
    return KS_WRITE;
  if (strcmp(s, "delete") == 0)
    return KS_DELETE;
  usage();
  return 0;
}

static void
status(void)
{
  struct ks_info in;

  whoami();
  for (int i = 0; ks_status(i, &in) == 0; i++)
    printf("%s  %s  [%s%s%s]\n", in.file, in.user,
           in.perm & KS_READ ? "r" : "-", in.perm & KS_WRITE ? "w" : "-",
           in.perm & KS_DELETE ? "d" : "-");
}

static void
audit(void)
{
  struct ks_event e;

  for (int i = 0; ks_audit(i, &e) == 0; i++)
    printf("%d %s %s %s %s\n", e.seq, e.user, e.action, e.target,
           e.allowed ? "ALLOWED" : "DENIED");
}

int
main(int argc, char *argv[])
{
  if (argc < 2)
    usage();
  if (strcmp(argv[1], "whoami") == 0)
    whoami();
  else if (strcmp(argv[1], "useradd") == 0 && (argc == 4 || argc == 5))
    result(ks_useradd(argv[2], argv[3], argc == 5 ? role(argv[4]) : KS_EMPLOYEE),
           "User Created");
  else if (strcmp(argv[1], "setrole") == 0 && argc == 4)
    result(ks_setrole(argv[2], role(argv[3])), "Role Changed");
  else if (strcmp(argv[1], "protect") == 0 && argc == 3)
    result(ks_protect(argv[2]), "Protection Enabled");
  else if (strcmp(argv[1], "unprotect") == 0 && argc == 3)
    result(ks_unprotect(argv[2]), "Protection Removed");
  else if (strcmp(argv[1], "grant") == 0 && argc == 5)
    result(ks_grant(argv[2], argv[3], perm(argv[4])), "Permission Granted");
  else if (strcmp(argv[1], "revoke") == 0 && argc == 5)
    result(ks_revoke(argv[2], argv[3], perm(argv[4])), "Permission Revoked");
  else if (strcmp(argv[1], "status") == 0)
    status();
  else if (strcmp(argv[1], "audit") == 0)
    audit();
  else
    usage();
  exit(0);
}
