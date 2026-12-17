
# K-SHIELD

**Dynamic Kernel-Level Role-Based File Access Control System in xv6**

K-SHIELD adds users, login, roles and per-file permissions to the xv6 teaching operating system (RISC-V). Every permission decision is made inside the kernel, so user programs cannot skip it.

Built by Javeria Waheed Mirza for an Operating Systems lab project. Based on [mit-pdos/xv6-riscv](https://github.com/mit-pdos/xv6-riscv) (starting commit `fa2ddcb`).

## Features

- Login with a name and password. The password is shown as `*` while typed.
- Two roles: **admin** and **employee**.
- The admin can protect files and grant or revoke **read**, **write** and **delete** permission while the system is running.
- The kernel checks permissions in `open`, `unlink` and `exec`. Rules follow the file's inode, so a second name made with `ln` is still protected.
- System programs (`login`, `sh`, `kshield`, ...) are protected at boot.
- An audit log keeps the latest 64 security events.
- `kill` protection: nobody can kill process 1, and an employee can kill only their own processes.

## Build and run

On Ubuntu (or WSL):

```
sudo apt-get install -y git build-essential qemu-system-misc \
     gcc-riscv64-linux-gnu binutils-riscv64-linux-gnu
git clone https://github.com/javeria9002/xv6-kshield.git
cd xv6-kshield
make qemu
```

To quit, press `Ctrl+A`, release, then press `X`.
After changing code, run `rm -f fs.img` before `make qemu` so the disk is rebuilt.

## Default account

| User | Password | Role |
|---|---|---|
| admin | admin123 | admin |

## Commands

```
kshield whoami
kshield useradd NAME PASSWORD [employee|admin]
kshield setrole NAME employee|admin
kshield protect FILE
kshield unprotect FILE
kshield grant NAME FILE read|write|delete
kshield revoke NAME FILE read|write|delete
kshield status
kshield audit
exit
```

## Demo

Log in as `admin`:

```
kshield useradd ali ali123
echo Salary-5000 > salary.txt
kshield protect salary.txt
kshield grant ali salary.txt read
exit
```

Log in as `ali` / `ali123`:

```
cat salary.txt                  (allowed)
echo NewSalary > salary.txt     (denied)
rm salary.txt                   (denied)
ln salary.txt copy              (works, but writing to copy is denied)
```

Log in as `admin` again and run `kshield audit` to see every decision.

## Where the code is

| Area | Files |
|---|---|
| Security manager (new) | `kernel/kshield.c`, `kernel/kshield.h` |
| Enforcement | `kernel/sysfile.c`, `kernel/exec.c`, `kernel/proc.c` |
| System calls | `kernel/syscall.c`, `kernel/syscall.h`, `user/usys.pl`, `user/user.h` |
| Password stars | `kernel/console.c`, `user/login.c` |
| User programs (new) | `user/login.c`, `user/kshield.c` 

## License

xv6 is released under the MIT license; see `LICENSE`.
