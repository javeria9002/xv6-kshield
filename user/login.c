#include "kernel/types.h"
#include "user/user.h"

static void
readline(char *prompt, char *buf, int n)
{
  printf("%s", prompt);
  gets(buf, n);
  if (buf[0] == 0)
    exit(1);
  int len = strlen(buf);
  if (buf[len - 1] == '\n' || buf[len - 1] == '\r')
    buf[len - 1] = 0;
}

int
main(void)
{
  char name[32], pass[32];
  char *argv[] = {"sh", 0};

  for (;;) {
    readline("K-SHIELD login: ", name, sizeof(name));
    ks_hide(1);
    readline("Password: ", pass, sizeof(pass));
    ks_hide(0);
    if (ks_login(name, pass) == 0)
      break;
    printf("Login failed\n");
  }
  printf("Welcome, %s. Type exit to log out.\n", name);
  exec("sh", argv);
  printf("login: cannot start sh\n");
  exit(1);
}
