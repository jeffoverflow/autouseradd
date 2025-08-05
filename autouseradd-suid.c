#define _GNU_SOURCE

#include "autouseradd_common.h"
#include <err.h>
#include <getopt.h>
#include <grp.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

const struct option long_options[] = {
  {"user",           required_argument, 0, 'u'},
  {"group",          required_argument, 0, 'g'},
  {"shell",          required_argument, 0, 's'},
  {"cwd",            required_argument, 0, 'C'},
  {"env",            required_argument, 0, 'e'},
  {"no-create-home", no_argument,       0, 'M'},
  {"help",           no_argument,       0, 'h'},
  {"version",        no_argument,       0, 'v'},
  {0, 0, 0, 0}
};

static void usage(void) {
  printf("synopsis: autouseradd [-u NAME] [-g NAME] [COMMAND [ARGS]]\n"
    "\n"
    "autouseradd adds a user and group named after that user to the system,\n"
    "then invokes a command as that user.\n"
    "\n"
    "Options:\n"
    "  -u, --user NAME       use NAME as the username for the created user\n"
    "  -g, --group NAME      use NAME as the group name for the created user\n"
    "  -s, --shell PATH      use PATH as the user's login shell\n"
    "  -c, --cwd PATH        set the working directory to PATH\n"
    "  -e, --env NAME=VALUE  set the environment variable NAME to VALUE\n"
    "  --no-create-home      do not attempt to create a home directory for the user\n"
    "  --help                print this help and exit\n"
    "  --version             print the version and exit\n"
    "\n"
    "See the man page for a more complete description.\n");
}

int main(int argc, char* argv[]) {
  const char* user = "auto";
  const char* group = NULL;
  const char* shell = "/bin/bash";
  int envc = 0;
  char* envs[MAX_ENV_VARS];
  char* cwd = NULL;
  bool create_home = true;
  error_code_t result = ERR_SUCCESS;

  // Initialize environment array
  memset(envs, 0, sizeof(envs));

  int c;
  while ((c = getopt_long(argc, argv, "+u:g:s:C:e:Mhv", long_options, NULL)) != -1) {
    switch (c) {
      case 'u':
        if (!validate_username(optarg)) {
          errx(ERR_INVALID_ARGS, "invalid username: %s", optarg);
        }
        user = optarg;
        break;
      case 'g':
        if (!validate_username(optarg)) {
          errx(ERR_INVALID_ARGS, "invalid group name: %s", optarg);
        }
        group = optarg;
        break;
      case 's':
        if (!validate_shell_path(optarg)) {
          errx(ERR_INVALID_ARGS, "invalid shell path: %s", optarg);
        }
        shell = optarg;
        break;
      case 'C':
        if (!optarg || strlen(optarg) == 0) {
          errx(ERR_INVALID_ARGS, "invalid working directory");
        }
        cwd = optarg;
        break;
      case 'e':
        if (envc >= MAX_ENV_VARS) {
          errx(ERR_INVALID_ARGS, "too many environment variables (max %d)", MAX_ENV_VARS);
        }
        if (!optarg || strlen(optarg) > MAX_ENV_VAR_LEN) {
          errx(ERR_INVALID_ARGS, "invalid environment variable");
        }
        envs[envc++] = optarg;
        break;
      case 'M':
        create_home = false;
        break;
      case 'h':
        usage();
        exit(ERR_SUCCESS);
      case 'v':
        printf("autouseradd %s\n", AUTOUSERADD_VERSION);
        exit(ERR_SUCCESS);
      case '?':
        exit(ERR_INVALID_ARGS);
      default:
        errx(ERR_INVALID_ARGS, "option parsing failed");
    }
  }
  
  if (group == NULL) {
    group = user;
  }

  // Security checks
  uid_t ruid, euid, suid;
  gid_t rgid, egid, sgid;
  
  if (getresuid(&ruid, &euid, &suid) != 0) {
    err(ERR_SYSTEM_ERROR, "getresuid");
  }
  if (getresgid(&rgid, &egid, &sgid) != 0) {
    err(ERR_SYSTEM_ERROR, "getresgid");
  }
  
  if (ruid == root_uid || rgid == root_gid) {
    errx(ERR_PERMISSION_DENIED, "running as root is not permitted");
  }
  if (euid != root_uid) {
    errx(ERR_PERMISSION_DENIED, "setuid bit not set: %d", euid);
  }

  // Convert UIDs/GIDs to strings with error checking
  char* ruids = safe_itoa(ruid);
  char* rgids = safe_itoa(rgid);
  if (!ruids || !rgids) {
    free(ruids);
    free(rgids);
    errx(ERR_MEMORY_ERROR, "failed to allocate memory for ID conversion");
  }

  // Create group if it doesn't exist
  if (!group_exists(rgid)) {
    char* groupadd_args[] = {(char*)"/usr/sbin/groupadd", (char*)"--gid", rgids, (char*)group, NULL};
    result = run_command(groupadd_args);
    if (result != ERR_SUCCESS) {
      free(ruids);
      free(rgids);
      errx(result, "failed to create group %s", group);
    }
  } else {
    printf("groupadd: warning: the gid %d already exists.\n", rgid);
  }
  
  // Create user if it doesn't exist
  if (!user_exists(ruid)) {
    char* useradd_args[] = {
      (char*)"/usr/sbin/useradd", 
      (char*)"--no-user-group",
      (char*)(create_home ? "--create-home" : "--no-create-home"),
      (char*)"--uid", ruids, 
      (char*)"--gid", rgids, 
      (char*)"--shell", (char*)shell, 
      (char*)user, 
      NULL
    };
    result = run_command(useradd_args);
    if (result != ERR_SUCCESS) {
      free(ruids);
      free(rgids);
      errx(result, "failed to create user %s", user);
    }
  } else {
    printf("useradd: warning: the uid %d already exists.\n", ruid);
  }

  free(ruids);
  free(rgids);

  // Verify user creation and set HOME
  struct passwd* pwent = getpwuid(ruid);
  if (pwent == NULL) {
    err(ERR_SYSTEM_ERROR, "getpwuid after user creation");
  }
  if (pwent->pw_dir == NULL || strlen(pwent->pw_dir) == 0) {
    errx(ERR_SYSTEM_ERROR, "user created without home directory");
  }
  
  if (setenv("HOME", pwent->pw_dir, 1) != 0) {
    err(ERR_SYSTEM_ERROR, "failed to set HOME environment variable");
  }

  // Drop privileges
  if (setresgid(rgid, rgid, rgid) == -1) {
    err(ERR_SYSTEM_ERROR, "setresgid");
  }
  if (setresuid(ruid, ruid, ruid) == -1) {
    err(ERR_SYSTEM_ERROR, "setresuid");
  }

  // Change working directory if specified
  if (cwd != NULL && chdir(cwd) == -1) {
    err(ERR_SYSTEM_ERROR, "chdir to %s", cwd);
  }

  // Set environment variables
  for (int i = 0; i < envc; i++) {
    if (putenv(envs[i]) != 0) {
      err(ERR_SYSTEM_ERROR, "failed to set environment variable: %s", envs[i]);
    }
  }

  // Execute the specified command or shell
  if (argc == optind) {
    execl(shell, shell, (char*) NULL);
  } else {
    execvp(argv[optind], &argv[optind]);
  }
  
  err(ERR_SYSTEM_ERROR, "exec failed");
}
