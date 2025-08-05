#define _GNU_SOURCE

#include "autouseradd_common.h"
#include <err.h>
#include <errno.h>
#include <grp.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include <limits.h>

// Root user/group constants
const uid_t root_uid = 0;
const gid_t root_gid = 0;

// Environment variables to propagate (from ld.so manual)
const char* secure_envs[] = {
  "GCONV_PATH",
  "GETCONF_DIR", 
  "HOSTALIASES",
  "LD_AUDIT",
  "LD_DEBUG",
  "LD_DYNAMIC_WEAK",
  "LD_LIBRARY_PATH",
  "LD_ORIGIN_PATH",
  "LD_PREFER_MAP_32BIT_EXEC",
  "LD_PROFILE_OUTPUT",
  "LD_PROFILE",
  "LD_USE_LOAD_BIAS",
  "LOCALDOMAIN",
  "LOCPATH",
  "MALLOC_TRACE",
  "NIS_PATH",
  "NLSPATH",
  "RES_OPTIONS",
  "RESOLV_HOST_CONF",
  "TMPDIR",
  "TZDIR"
};

const size_t secure_envs_count = sizeof(secure_envs) / sizeof(char*);

// Validate username against POSIX standards
bool validate_username(const char* username) {
  if (!username || strlen(username) == 0 || strlen(username) > MAX_USERNAME_LEN) {
    return false;
  }
  
  // First character must be a letter or underscore
  if (!((username[0] >= 'a' && username[0] <= 'z') || 
        (username[0] >= 'A' && username[0] <= 'Z') || 
        username[0] == '_')) {
    return false;
  }
  
  // Subsequent characters can be alphanumeric, underscore, or dash
  for (size_t i = 1; i < strlen(username); i++) {
    char c = username[i];
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || 
          (c >= '0' && c <= '9') || c == '_' || c == '-')) {
      return false;
    }
  }
  
  return true;
}

// Validate shell path
bool validate_shell_path(const char* shell) {
  if (!shell || strlen(shell) == 0 || strlen(shell) > MAX_SHELL_PATH_LEN) {
    return false;
  }
  
  // Shell must be an absolute path
  if (shell[0] != '/') {
    return false;
  }
  
  // Check if shell exists and is executable
  return access(shell, X_OK) == 0;
}

// Validate environment variable value for security
int validate_env_value(const char* value) {
  if (!value) {
    return 0;
  }
  
  size_t len = strlen(value);
  if (len == 0 || len > MAX_ENV_VAR_LEN) {
    return 0;
  }
  
  // Check for potentially dangerous characters
  for (size_t i = 0; i < len; i++) {
    char c = value[i];
    // Reject null bytes and other control characters except newline and tab
    if (c == '\0' || (c < 32 && c != '\n' && c != '\t')) {
      return 0;
    }
  }
  
  return 1;
}

// Safe integer to string conversion with bounds checking
char* safe_itoa(int id) {
  if (id < 0 || id > INT_MAX) {
    return NULL;
  }
  
  char* s = malloc(12);  // Enough for INT_MAX + null terminator
  if (!s) {
    return NULL;
  }
  
  if (snprintf(s, 12, "%d", id) < 0) {
    free(s);
    return NULL;
  }
  
  return s;
}

// Check if user already exists with enhanced error handling
bool user_exists(uid_t uid) {
  errno = 0;
  struct passwd* pw = getpwuid(uid);
  if (pw != NULL) {
    return true;
  }
  if (errno != 0 && errno != ENOENT) {
    err(ERR_SYSTEM_ERROR, "getpwuid failed");
  }
  return false;
}

// Check if group already exists with enhanced error handling
bool group_exists(gid_t gid) {
  errno = 0;
  struct group* gr = getgrgid(gid);
  if (gr != NULL) {
    return true;
  }
  if (errno != 0 && errno != ENOENT) {
    err(ERR_SYSTEM_ERROR, "getgrgid failed");
  }
  return false;
}

// Enhanced run function with better error reporting
error_code_t run_command(char* args[]) {
  if (!args || !args[0]) {
    return ERR_INVALID_ARGS;
  }

  pid_t pid = fork();
  if (pid == 0) {
    // Child process
    execv(args[0], args);
    _exit(ERR_SYSTEM_ERROR);  // Use _exit in child to avoid cleanup issues
  } else if (pid == -1) {
    return ERR_SYSTEM_ERROR;
  }
  
  int status;
  if (waitpid(pid, &status, 0) == -1) {
    return ERR_SYSTEM_ERROR;
  }
  
  if (!WIFEXITED(status) || WEXITSTATUS(status) != EXIT_SUCCESS) {
    fprintf(stderr, "Command %s failed with status %d\n", args[0], 
            WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    return ERR_SYSTEM_ERROR;
  }
  
  return ERR_SUCCESS;
}