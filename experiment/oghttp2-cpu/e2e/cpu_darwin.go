package main

/*
#include <libproc.h>
#include <mach/mach_time.h>

static int cpu_ticks(int pid, uint64_t *user, uint64_t *system) {
  struct rusage_info_v4 info;
  int rc = proc_pid_rusage(pid, RUSAGE_INFO_V4, (rusage_info_t *)&info);
  *user = info.ri_user_time;
  *system = info.ri_system_time;
  return rc;
}
*/
import "C"

func cpuTime(pid int) (float64, float64) {
	var base C.mach_timebase_info_data_t
	C.mach_timebase_info(&base)
	var user, system C.uint64_t
	if C.cpu_ticks(C.int(pid), &user, &system) != 0 {
		panic("cannot read the CPU time of envoy")
	}
	seconds := float64(base.numer) / float64(base.denom) / 1e9
	return float64(user+system) * seconds, float64(user) * seconds
}
