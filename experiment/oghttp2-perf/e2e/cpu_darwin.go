package main

/*
#include <libproc.h>
#include <mach/mach_time.h>

static int usage(int pid, struct rusage_info_v6 *info) {
  return proc_pid_rusage(pid, RUSAGE_INFO_V6, (rusage_info_t *)info);
}
*/
import "C"

func readCounters(pid int) counters {
	var base C.mach_timebase_info_data_t
	C.mach_timebase_info(&base)
	var info C.struct_rusage_info_v6
	if C.usage(C.int(pid), &info) != 0 {
		panic("cannot read the counters of envoy")
	}
	seconds := float64(base.numer) / float64(base.denom) / 1e9
	return counters{
		seconds:      float64(info.ri_user_time+info.ri_system_time) * seconds,
		cycles:       float64(info.ri_cycles),
		instructions: float64(info.ri_instructions),
	}
}
