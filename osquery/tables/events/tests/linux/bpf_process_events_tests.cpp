/**
 * Copyright (c) 2014-present, The osquery authors
 *
 * This source code is licensed as defined by the LICENSE file found in the
 * root directory of this source tree.
 *
 * SPDX-License-Identifier: (Apache-2.0 OR GPL-2.0-only)
 */

#include <gtest/gtest.h>

#include <osquery/events/linux/bpf/bpf_process_event_publisher.h>
#include <osquery/tables/events/linux/bpf_process_events.h>

namespace osquery {

class BPFProcessEventsTests : public testing::Test {};

TEST_F(BPFProcessEventsTests, test_event_row_generation) {
  BPFProcessEvent event = {};
  event.timestamp = 123456789;
  event.pid = 100;
  event.tid = 101;
  event.ppid = 1;
  event.uid = 1000;
  event.gid = 1000;
  event.cgroup_id = 42;
  event.exit_code = 0;
  event.duration = 5000;
  event.probe_error = 0;
  event.probe_error_mask = 0;
  event.comm = "test_cmd";
  event.path = "/bin/test_cmd";
  event.cwd = "/home/user";
  event.args = "arg1 arg2";

  Row row;
  bool status = BPFProcessEventSubscriber::generateRow(row, event);
  ASSERT_TRUE(status);

  EXPECT_EQ(row["tid"], "101");
  EXPECT_EQ(row["pid"], "100");
  EXPECT_EQ(row["parent"], "1");
  EXPECT_EQ(row["uid"], "1000");
  EXPECT_EQ(row["gid"], "1000");
  EXPECT_EQ(row["cid"], "42");
  EXPECT_EQ(row["exit_code"], "0");
  EXPECT_EQ(row["probe_error"], "0");
  EXPECT_EQ(row["probe_error_mask"], "0");
  EXPECT_EQ(row["probe_error_reason"], "");
  EXPECT_EQ(row["syscall"], "execve");
  EXPECT_EQ(row["path"], "/bin/test_cmd");
  EXPECT_EQ(row["cwd"], "/home/user");
  EXPECT_EQ(row["cmdline"], "arg1 arg2");
  EXPECT_EQ(row["duration"], "5000");
  EXPECT_EQ(row["ntime"], "123456789");
  EXPECT_EQ(row["json_cmdline"], "[\"arg1\",\"arg2\"]");
}

TEST_F(BPFProcessEventsTests, test_failed_event) {
  BPFProcessEvent event = {};
  event.exit_code = -1; // Failed syscall

  Row row;
  bool status = BPFProcessEventSubscriber::generateRow(row, event);
  ASSERT_FALSE(status);
}

TEST_F(BPFProcessEventsTests, test_json_cmdline_complex) {
  BPFProcessEvent event = {};
  event.timestamp = 1;
  event.pid = 1;
  event.args = "ls -la /home/user";

  Row row;
  bool status = BPFProcessEventSubscriber::generateRow(row, event);
  ASSERT_TRUE(status);

  EXPECT_EQ(row["cmdline"], "ls -la /home/user");
  EXPECT_EQ(row["json_cmdline"], "[\"ls\",\"-la\",\"/home/user\"]");
}

TEST_F(BPFProcessEventsTests, test_probe_error_reason_generation) {
  BPFProcessEvent event = {};
  event.timestamp = 1;
  event.pid = 1;
  event.exit_code = 0;
  event.probe_error = 1;
  event.probe_error_mask =
      kProcessEventProbeErrPathRead | kProcessEventProbeErrArgvPtrRead;

  Row row;
  bool status = BPFProcessEventSubscriber::generateRow(row, event);
  ASSERT_TRUE(status);

  EXPECT_EQ(row["probe_error"], "1");
  EXPECT_EQ(row["probe_error_mask"],
            std::to_string(kProcessEventProbeErrPathRead |
                           kProcessEventProbeErrArgvPtrRead));
  EXPECT_EQ(row["probe_error_reason"], "path_read,argv_pointer_read");
}

TEST_F(BPFProcessEventsTests, test_path_read_fallback_to_argv0) {
  BPFProcessEvent event = {};
  event.timestamp = 1;
  event.pid = 1;
  event.exit_code = 0;
  event.probe_error = 1;
  event.probe_error_mask = kProcessEventProbeErrPathRead;
  event.path = "";
  event.args = "man echo";

  Row row;
  bool status = BPFProcessEventSubscriber::generateRow(row, event);
  ASSERT_TRUE(status);

  EXPECT_EQ(row["path"], "man");
  EXPECT_EQ(row["probe_error"], "0");
  EXPECT_EQ(row["probe_error_mask"], "0");
  EXPECT_EQ(row["probe_error_reason"], "");
}

TEST_F(BPFProcessEventsTests, test_execveat_syscall_column) {
  BPFProcessEvent event = {};
  event.timestamp = 1;
  event.pid = 1;
  event.exit_code = 0;
  event.syscall_id = ProcessEventSyscall::Execveat;
  event.path = "/proc/self/fd/3";

  Row row;
  bool status = BPFProcessEventSubscriber::generateRow(row, event);
  ASSERT_TRUE(status);

  EXPECT_EQ(row["syscall"], "execveat");
}

// cgroup ids are cgroupfs inode numbers and outgrow 32 bits on long-running
// hosts, so the value must survive the trip to the cid column intact.
TEST_F(BPFProcessEventsTests, test_cgroup_id_beyond_32_bits) {
  BPFProcessEvent event = {};
  event.timestamp = 1;
  event.pid = 1;
  event.exit_code = 0;
  event.cgroup_id = 4294967297ULL; // 2^32 + 1

  Row row;
  bool status = BPFProcessEventSubscriber::generateRow(row, event);
  ASSERT_TRUE(status);

  EXPECT_EQ(row["cid"], "4294967297");
}

TEST_F(BPFProcessEventsTests, test_truncated_path_reasons) {
  BPFProcessEvent event = {};
  event.timestamp = 1;
  event.pid = 1;
  event.exit_code = 0;
  event.probe_error = 1;
  event.probe_error_mask = kProcessEventProbeErrCwdTruncated;
  event.cwd = ".../gg/hh/ii/jj";

  Row row;
  bool status = BPFProcessEventSubscriber::generateRow(row, event);
  ASSERT_TRUE(status);

  EXPECT_EQ(row["probe_error"], "1");
  EXPECT_EQ(row["probe_error_reason"], "cwd_truncated");
  EXPECT_EQ(row["cwd"], ".../gg/hh/ii/jj");
}

// A component cut short and a buffer that ran out are reported separately from
// a walk that ran out of depth: the value here is a path whose leaves are
// missing, not whose ancestors are, and one of its components is not the name
// the kernel holds.
TEST_F(BPFProcessEventsTests, test_truncated_component_reasons) {
  BPFProcessEvent event = {};
  event.timestamp = 1;
  event.pid = 1;
  event.exit_code = 0;
  event.probe_error = 1;
  event.probe_error_mask =
      kProcessEventProbeErrCwdTruncated | kProcessEventProbeErrCwdComponent;
  event.cwd = "/run/containerd/io.containerd.runtime.v2.task/k8s.io/...";

  Row row;
  bool status = BPFProcessEventSubscriber::generateRow(row, event);
  ASSERT_TRUE(status);

  EXPECT_EQ(row["probe_error"], "1");
  EXPECT_EQ(row["probe_error_reason"], "cwd_truncated,cwd_component_truncated");
}

TEST_F(BPFProcessEventsTests, test_truncated_exe_path_component_reason) {
  BPFProcessEvent event = {};
  event.timestamp = 1;
  event.pid = 1;
  event.exit_code = 0;
  event.probe_error = 1;
  event.probe_error_mask = kProcessEventProbeErrPathComponent;
  event.path = "/opt/0123456789012345678901234567890/bin";

  Row row;
  bool status = BPFProcessEventSubscriber::generateRow(row, event);
  ASSERT_TRUE(status);

  EXPECT_EQ(row["probe_error_reason"], "path_component_truncated");
}

} // namespace osquery
