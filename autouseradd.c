#define _GNU_SOURCE

#include "autouseradd_common.h"
#include <err.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define XSTR(s) #s
#define STR(s) XSTR(s)

int main(int argc, char* argv[]) {
  if (argc < 1 || !argv[0]) {
    errx(1, "invalid argument vector");
  }

  // Calculate required array size with safety margin
  size_t total_env_count = 0;
  for (size_t i = 0; i < secure_envs_count; i++) {
    if (getenv(secure_envs[i]) != NULL) {
      total_env_count++;
    }
  }
  
  // Ensure we don't exceed reasonable limits
  if (total_env_count > MAX_ENV_COUNT) {
    errx(1, "too many environment variables to propagate");
  }
  
  size_t args_size = 1 + (total_env_count * 2) + argc + 1;  // +1 for NULL terminator
  char** args = malloc(args_size * sizeof(char*));
  if (!args) {
    err(1, "failed to allocate argument array");
  }

  size_t a = 0;
  args[a++] = argv[0];

  // Process environment variables with validation
  for (size_t i = 0; i < secure_envs_count; i++) {
    const char* env_value = getenv(secure_envs[i]);
    if (env_value != NULL) {
      if (!validate_env_value(env_value)) {
        fprintf(stderr, "Warning: skipping invalid environment variable %s\n", secure_envs[i]);
        continue;
      }
      
      // Use safer string formatting
      size_t env_arg_len = strlen(secure_envs[i]) + strlen(env_value) + 7; // "--env=" + "=" + null
      char* env_arg = malloc(env_arg_len);
      if (!env_arg) {
        // Clean up allocated memory before exiting
        for (size_t j = 1; j < a; j++) {
          if (strncmp(args[j], "--env=", 6) == 0) {
            free(args[j]);
          }
        }
        free(args);
        err(1, "failed to allocate memory for environment argument");
      }
      
      int ret = snprintf(env_arg, env_arg_len, "--env=%s=%s", secure_envs[i], env_value);
      if (ret < 0 || (size_t)ret >= env_arg_len) {
        free(env_arg);
        // Clean up previously allocated env args
        for (size_t j = 1; j < a; j++) {
          if (strncmp(args[j], "--env=", 6) == 0) {
            free(args[j]);
          }
        }
        free(args);
        errx(1, "failed to format environment argument for %s", secure_envs[i]);
      }
      
      args[a++] = env_arg;
    }
  }

  // Copy original arguments (skip argv[0] which is already copied)
  for (int i = 1; i < argc; i++) {
    args[a++] = argv[i];
  }

  args[a] = NULL;

  // Verify we haven't exceeded our allocated space
  if (a >= args_size) {
    // Clean up allocated env args before exiting
    for (size_t j = 1; j < a; j++) {
      if (strncmp(args[j], "--env=", 6) == 0) {
        free(args[j]);
      }
    }
    free(args);
    errx(1, "argument array overflow detected");
  }

  // Execute the SUID binary
  execv(STR(PREFIX) "/libexec/autouseradd-suid", args);
  
  // If execv fails, clean up allocated memory before error exit
  int exec_errno = errno;
  for (size_t j = 1; j < a; j++) {
    if (strncmp(args[j], "--env=", 6) == 0) {
      free(args[j]);
    }
  }
  free(args);
  
  errno = exec_errno;
  err(1, "exec");
}
