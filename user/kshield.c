#include "kernel/types.h"
#include "kernel/kshield.h"
#include "user/user.h"

static void
usage(void)
{
  printf("usage: kshield whoami\n");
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

int
main(int argc, char *argv[])
{
  if (argc < 2)
    usage();
  if (strcmp(argv[1], "whoami") == 0)
    whoami();
  else
    usage();
  exit(0);
}
