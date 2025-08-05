#ifndef AUTOUSERADD_COMMON_H
#define AUTOUSERADD_COMMON_H

#include <stdbool.h>
#include <sys/types.h>

// Version information
#define AUTOUSERADD_VERSION "1.2.0"

// Security and performance constants
#define MAX_USERNAME_LEN 32
#define MAX_SHELL_PATH_LEN 256
#define MAX_ENV_VARS 64
#define MAX_ENV_VAR_LEN 1024
#define MAX_ENV_COUNT 35

// Error codes for better error handling
typedef enum {
  ERR_SUCCESS = 0,
  ERR_INVALID_ARGS = 1,
  ERR_PERMISSION_DENIED = 2,
  ERR_USER_EXISTS = 3,
  ERR_GROUP_EXISTS = 4,
  ERR_SYSTEM_ERROR = 5,
  ERR_MEMORY_ERROR = 6
} error_code_t;

// Root user/group constants
extern const uid_t root_uid;
extern const gid_t root_gid;

// Environment variables to propagate (from ld.so manual)
extern const char* secure_envs[];
extern const size_t secure_envs_count;

// Function prototypes for shared utilities
bool validate_username(const char* username);
bool validate_shell_path(const char* shell);
int validate_env_value(const char* value);
char* safe_itoa(int id);
bool user_exists(uid_t uid);
bool group_exists(gid_t gid);
error_code_t run_command(char* args[]);

#endif /* AUTOUSERADD_COMMON_H */