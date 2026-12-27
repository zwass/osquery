/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#ifndef OSQUERY_EVENTS_LINUX_BPF_BPF_PROCESS_EVENTS_H_
#define OSQUERY_EVENTS_LINUX_BPF_BPF_PROCESS_EVENTS_H_

#include <linux/types.h>

#define TASK_COMM_LEN 16
#define MAX_PATH_LEN 256
#define MAX_ARGS_LEN 512

// Bitmask values stored in process_event::probe_error_mask.
#define PROCESS_EVENT_PROBE_ERR_CWD_FS 0x00000001U
#define PROCESS_EVENT_PROBE_ERR_CWD_DENTRY 0x00000002U
#define PROCESS_EVENT_PROBE_ERR_PATH_READ 0x00000004U
#define PROCESS_EVENT_PROBE_ERR_ARGV_PTR_READ 0x00000008U
#define PROCESS_EVENT_PROBE_ERR_ARGV_STR_READ 0x00000010U
#define PROCESS_EVENT_PROBE_ERR_MM_READ 0x00000020U
#define PROCESS_EVENT_PROBE_ERR_MM_ARG_RANGE 0x00000040U
// The value is not the whole path. Either the walk ran out of depth before
// reaching the root, leaving the innermost MAX_CWD_DEPTH components behind a
// leading "...", or the buffer ran out while the components were written back,
// leaving the outermost ones followed by a trailing "...". Without this flag an
// incomplete path is indistinguishable from a correct absolute one.
#define PROCESS_EVENT_PROBE_ERR_CWD_TRUNCATED 0x00000080U
#define PROCESS_EVENT_PROBE_ERR_PATH_TRUNCATED 0x00000100U
// A single component did not fit in MAX_CWD_COMPONENT and was cut short. The
// result still reads as an ordinary name, which is what makes it worth
// reporting: a 64-character container id arrives as its first 31 characters
// and looks like a directory that exists.
#define PROCESS_EVENT_PROBE_ERR_CWD_COMPONENT 0x00000200U
#define PROCESS_EVENT_PROBE_ERR_PATH_COMPONENT 0x00000400U

// Values for process_event::syscall_id.
#define PROCESS_EVENT_SYSCALL_EXECVE 0
#define PROCESS_EVENT_SYSCALL_EXECVEAT 1

// Event structure shared between BPF program and userspace
struct process_event {
  __u64 timestamp; // BPF timestamp (ktime_get_ns)
  __u64 pid; // Process ID
  __u64 tid; // Thread ID
  __u64 ppid; // Parent PID
  __u64 uid; // User ID
  __u64 gid; // Group ID
  // Cgroup ids are cgroupfs inode numbers and do exceed 32 bits on
  // long-running hosts; the cid column is declared BIGINT for that reason.
  __u64 cgroup_id; // Cgroup ID
  __s64 exit_code; // Exit code from the exec syscall
  __u64 duration; // Syscall duration in nanoseconds
  __u64 exec_flags; // execveat() flags; always 0 for execve()
  __u8 syscall_id; // PROCESS_EVENT_SYSCALL_* value
  __u8 probe_error; // Error flag
  __u32 probe_error_mask; // Bitmask describing which probe reads failed

  char comm[TASK_COMM_LEN]; // Command name (from task_struct)
  char path[MAX_PATH_LEN]; // Binary path
  char cwd[MAX_PATH_LEN]; // Current working directory
  char args[MAX_ARGS_LEN]; // Command line arguments (space-separated)
};

#endif // OSQUERY_EVENTS_LINUX_BPF_BPF_PROCESS_EVENTS_H_
